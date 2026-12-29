import { join } from "node:path";
import { CrowdsecStatusSchema, WafExclusionsSchema } from "@npc/shared";
import type { CrowdsecStatus, HubOperationResult } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { ProcessAdapter } from "../adapters/spawn";
import type { SecretBox } from "../adapters/secrets";
import type { Logger } from "../adapters/logger";
import type { Config } from "../paths";
import type { NginxSupervisor } from "../supervisor/nginx";
import { createHostModelRepository } from "../nginx/model";
import type { HostModel } from "../nginx/model";
import { readSecuritySettings } from "../settings";
import { CrowdsecSupervisor } from "./supervisor";
import { createCscli, CscliAbortedError } from "./cscli";
import { cancellableProcesses } from "./process";
import { bootstrap, readSecret, reconcilePrivateAllowlist } from "./bootstrap";
import { atomicText } from "./files";
import { renderConfig, renderProfiles } from "./config";
import { applyAppsec, renderAppsecConfig, renderCrsSetup } from "./appsec";
import { upgradeHub } from "./hub";
import { createLogRotation } from "./logs";
import type { CrowdsecRenderContext } from "./context";
import type { EventBus } from "../events/bus";
import { createWafDigest } from "../events/waf-digest";
import { createCrsCatalogue } from "./crs-catalogue";
import { crsDirectory, crsSetupBase } from "./crs-layout";
import { exclusionRow } from "./exclusions";

export function createCrowdsecArea(deps: { db: DatabaseConnection; files: FileSystem; processes: ProcessAdapter;
  secrets: SecretBox; paths: Config; logger: Logger; nginx: Pick<NginxSupervisor, "reopen">;
  fetch?: typeof fetch; events?: EventBus; now?: () => Date;
  settings?: { read(): { notifications: { wafDigest: boolean } } } }) {
  const { db, files, paths, logger } = deps;
  const root = paths.crowdsecDir;
  const supervisor = new CrowdsecSupervisor({ paths, processes: deps.processes, logger, killAfterMs: 4000,
    ...(deps.events ? { events: deps.events } : {}), now: () => (deps.now?.() ?? new Date()).getTime() });
  const commands = cancellableProcesses(deps.processes);
  const shutdown = new AbortController();
  const cscli = createCscli({ paths, processes: commands });
  const wafDigest = deps.settings ? createWafDigest({ cscli, settings: deps.settings, logger,
    now: deps.now ?? (() => new Date()), ...(deps.events ? { events: deps.events } : {}) }) : undefined;
  const repository = createHostModelRepository(db);
  const seedSetup = join(paths.crowdsecSeed, "data/crs-setup.conf");
  const crs = createCrsCatalogue(files, () => crsDirectory(files, root) ?? join(root, "data"));
  const rotation = createLogRotation({ files, dataDir: paths.dataDir, nginx: deps.nginx, logger });
  let apiKey: string | null = null;
  let lapi = false;
  let registered = false;
  let probe: ReturnType<typeof setInterval> | undefined;
  let unsubscribe: (() => void) | undefined;
  let probing = false;
  let stopped = false;
  let queue: Promise<unknown> = Promise.resolve();
  const serialize = <T>(operation: () => Promise<T>): Promise<T> => {
    const result = queue.then(() => {
      if (stopped) throw new CscliAbortedError(true);
      return operation();
    }); queue = result.catch(() => {}); return result;
  };
  const exclusions = () => WafExclusionsSchema.parse(db.query("SELECT * FROM waf_exclusions ORDER BY id").map(exclusionRow));
  const captchaHosts = (model: HostModel) => model.proxyHosts.filter((host) => host.enabled && host.wafMode !== "off" && host.wafRemediation === "captcha").flatMap((host) => host.domainNames);
  const rendered = (model: HostModel, directory = crsDirectory(files, root)) => {
    if (directory === null) throw new Error("The installed CRS rule set names no usable crs-setup.conf");
    const setup = join(directory, "crs-setup.conf");
    const settings = model.settings.security;
    const appsecModel = { ...model, exclusions: exclusions() };
    return new Map([
      [join(root, "appsec-configs/npc-main.yaml"), renderAppsecConfig(appsecModel, settings, crs.read().rules)],
      [join(root, "config.yaml"), renderConfig(root, settings)],
      [join(root, "profiles.yaml"), renderProfiles(captchaHosts(model))],
      [setup, renderCrsSetup(crsSetupBase(files, setup, seedSetup), settings, appsecModel)],
    ]);
  };
  const ready = async (settle = false): Promise<boolean> => {
    const deadline = performance.now() + 10000;
    if (settle) await new Promise((resolve) => setTimeout(resolve, 500));
    do {
      if (stopped) return false;
      lapi = supervisor.status().running && await cscli.lapiStatus();
      if (lapi && apiKey) {
        try {
          const response = await (deps.fetch ?? fetch)("http://127.0.0.1:7422/", { signal: AbortSignal.any([shutdown.signal, AbortSignal.timeout(500)]),
            headers: { "X-Crowdsec-Appsec-Api-Key": apiKey, "X-Crowdsec-Appsec-Ip": "198.51.100.254",
              "X-Crowdsec-Appsec-Host": "npc-health.invalid", "X-Crowdsec-Appsec-Uri": "/", "X-Crowdsec-Appsec-Verb": "GET" } });
          await response.body?.cancel();
          if (response.status === 200) return true;
        } catch { }
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    } while (performance.now() < deadline);
    return false;
  };
  const validate = async () => (await commands.run([paths.crowdsecBinary, "-c", join(root, "config.yaml"), "-t"],
    { env: { HOME: root }, timeoutMs: 10000, maxOutputBytes: 65536, signal: shutdown.signal })).exitCode === 0;
  const apply = (model = repository.load()) => serialize(async () => {
    rotation.check();
    if (!apiKey) return;
    const settings = model.settings.security;
    if (settings.communityBlocklist && !files.exists(join(root, "online_api_credentials.yaml"))) await cscli.capiRegister();
    const entries = rendered(model);
    const path = join(root, "appsec-configs/npc-main.yaml");
    const content = entries.get(path);
    if (!content) throw new Error("Missing AppSec configuration");
    const outcome = await applyAppsec({ files, path, content, additional: entries, validate,
      reload: () => supervisor.reload(), healthy: () => ready(true) });
    if (outcome === "applied") logger.info("CrowdSec configuration applied");
  });
  return {
    supervisor, cscli, wafDigest,
    registerCapi(): Promise<void> {
      return serialize(async () => {
        const path = join(root, "config.yaml");
        const before = files.readText(path);
        try {
          atomicText(files, path, renderConfig(root, { ...readSecuritySettings(db), communityBlocklist: true }));
          const credentials = join(root, "online_api_credentials.yaml");
          if (!files.exists(credentials)) await cscli.capiRegister();
          if (!await cscli.capiStatus()) throw new Error("CrowdSec CAPI authentication failed");
        } finally { atomicText(files, path, before); }
      });
    },
    async bootstrap() {
      const model = repository.load();
      apiKey = await bootstrap({ ...deps, cscli, settings: model.settings.security, captcha: captchaHosts(model) });
      const directory = crsDirectory(files, root);
      if (directory === null) logger.error("Installed CRS rule set names no usable crs-setup.conf; WAF strictness, thresholds and parameter exclusions are not in effect");
      for (const [path, content] of rendered(model, directory ?? join(root, "data"))) atomicText(files, path, content);
      registered = true;
    },
    async start() {
      const since = performance.now();
      supervisor.start();
      if (!await ready()) throw new Error("CrowdSec startup health check failed");
      logger.info("CrowdSec listeners ready", { readyMs: Math.round(performance.now() - since) });
      if (await reconcilePrivateAllowlist(cscli)) {
        if (!await supervisor.reload() || !await ready(true)) throw new Error("CrowdSec private allowlist activation failed");
      }
      rotation.start();
      wafDigest?.start();
      const probeLapi = () => {
        if (probing || stopped) return;
        if (!supervisor.status().running) { lapi = false; return; }
        probing = true;
        void cscli.lapiStatus().then((value) => { lapi = value; }).catch(() => { lapi = false; }).finally(() => { probing = false; });
      };
      probe = setInterval(probeLapi, 60000);
      probe.unref();
      unsubscribe = deps.events?.subscribe((event) => {
        if (event.type !== "supervisor_restart" || !event.key.startsWith("supervisor_restart:crowdsec:")) return;
        const timer = setTimeout(probeLapi, 3000); timer.unref();
      });
    },
    async stop() {
      stopped = true; clearInterval(probe); unsubscribe?.(); unsubscribe = undefined; rotation.stop();
      shutdown.abort(new CscliAbortedError(true));
      const cancelled = cscli.abortAll("CrowdSec area is shutting down");
      await wafDigest?.stop();
      await supervisor.stop(); lapi = false;
      await cancelled;
      await queue;
    },
    applyAppsec: apply,
    afterApply: apply,
    renderContext(): CrowdsecRenderContext {
      return { enabled: apiKey !== null, apiKey, settings: readSecuritySettings(db),
        captchaSecret: readSecret(db, deps.secrets, "security.captcha_secret_enc") };
    },
    status(): CrowdsecStatus {
      const { running, pid, restarts } = supervisor.status();
      return CrowdsecStatusSchema.parse({ running, pid, restarts, lapi: running && lapi,
        bouncerRegistered: registered, machineRegistered: registered, lastHubUpdate: readSecuritySettings(db).hub.lastUpdateAt });
    },
    upgradeHub(): Promise<HubOperationResult> {
      return serialize(() => upgradeHub({ files, root, cscli, metadata: readSecuritySettings(db).hub,
        signal: shutdown.signal,
        save: (metadata) => db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = 'security.hub'",
          [JSON.stringify(metadata), new Date().toISOString()]),
        validate: async () => {
          for (const [path, content] of rendered(repository.load())) {
            if (path.endsWith("/npc-main.yaml") || path.endsWith("/crs-setup.conf")) atomicText(files, path, content);
          }
          return validate();
        }, reload: () => supervisor.reload(), healthy: () => ready(true) }));
    },
  };
}
export type CrowdsecArea = ReturnType<typeof createCrowdsecArea>;
