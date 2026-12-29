import type { EventBus } from "../events/bus";
import { configApplyFailed, configRolledBack, emitSafely } from "../events/emitters";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { Cidr, GenerationSchema, IdSchema, z } from "@npc/shared";
import type { ApplyResult, EngineStatus, Generation } from "@npc/shared";
import { createFileSystem } from "../adapters/fs";
import type { FileSystem } from "../adapters/fs";
import * as spawn from "../adapters/spawn";
import type { ProcessAdapter } from "../adapters/spawn";
import { createLogger } from "../adapters/logger";
import type { Logger } from "../adapters/logger";
import type { DatabaseConnection } from "../adapters/sqlite";
import { managedRoots } from "../paths";
import type { Config } from "../paths";
import type { NginxSupervisor } from "../supervisor/nginx";
import { camelRow, createHostModelRepository, readUpstreamResolution } from "./model";
import type { HostModel, HostModelRepository } from "./model";
import { migrateNginx } from "./migration";
import { renderGeneration } from "./render";
import type { RenderedFiles } from "./render";
import { STREAM_BANS_HEADER, validateStreamBans } from "./render/stream-bans";
import { CHECK_GENERATION, createReconciler, generationDirectory, readGeneration, relativeFile, sha256 } from "./reconciler";
import { reloadObservation } from "./observation";
import type { ReloadObservation } from "./observation";

export interface Principal {
  kind: "user" | "api_token" | "system";
  userId?: number;
  role: "admin" | "operator" | "viewer";
  tokenScopes?: ("read" | "write" | "mcp" | "mcp_propose")[];
  label: string;
}
export interface AuditService {
  record(entry: { actor: Principal; action: string; objectType: string; objectId?: number; summary: string; diff?: unknown }): void;
}
export interface CheckResult<T> { value: T; accepted: boolean; output: string }
export interface ConfigEngine {
  ensureInitialGeneration(): Promise<void>;
  apply(trigger: string, actor: Principal): Promise<ApplyResult>;
  check<T>(work: () => T): Promise<CheckResult<T>>;
  applyStreamBans(content: string): Promise<boolean>;
  onApplied(listener: (trigger: string) => Promise<void>): () => void;
  status(): EngineStatus;
  renderPreview(): Promise<RenderedFiles>;
  listGenerations(): Generation[];
  generationFiles(id: number): RenderedFiles | undefined;
  close(): void;
  connectCrowdsec(runtime: CrowdsecEngineHooks): void;
}
export interface CrowdsecEngineHooks {
  renderContext(): HostModel["crowdsec"];
  afterApply(model: HostModel): Promise<void>;
}
export interface EngineDependencies {
  db: DatabaseConnection;
  paths: Config;
  supervisor: Pick<NginxSupervisor, "reload" | "status">;
  files?: FileSystem;
  processes?: Pick<ProcessAdapter, "run">;
  repository?: HostModelRepository;
  logger?: Logger;
  audit?: AuditService;
  events?: EventBus;
  observation?: ReloadObservation;
  verificationMs?: number;
}
const system: Principal = { kind: "system", role: "admin", label: "startup" };
const bounded = (text: string) => text.slice(0, 65536);
function withoutPendingCertificates(model: HostModel): HostModel {
  const pending = new Set(model.certificates.filter((item) => item.status === "pending" && item.fingerprintSha256 === null).map((item) => item.id));
  const strip = <T extends { certificateId: number | null }>(host: T): T => host.certificateId !== null && pending.has(host.certificateId) ? { ...host, certificateId: null } : host;
  return { ...model, proxyHosts: model.proxyHosts.map(strip), redirectionHosts: model.redirectionHosts.map(strip), deadHosts: model.deadHosts.map(strip) };
}

export function createConfigEngine(deps: EngineDependencies): ConfigEngine {
  const { db, paths, supervisor } = deps;
  migrateNginx(db);
  const files = deps.files ?? createFileSystem(managedRoots(paths));
  const accessDirectory = join(paths.dataDir, "logs/access");
  files.mkdir(accessDirectory);
  files.chmodDirectory(accessDirectory, 0o750);
  const processes = deps.processes ?? spawn;
  let crowdsec: CrowdsecEngineHooks | undefined;
  const repository = deps.repository ?? createHostModelRepository(db, () => crowdsec?.renderContext() ?? { enabled: false, apiKey: null });
  const renderModel = () => {
    const model = repository.load();
    const cloudflare = join(paths.dataDir, "trusted-proxies/cloudflare.json");
    return { ...model, ...readUpstreamResolution(files), geoipAvailable: files.exists(join(paths.dataDir, "geoip/dbip-country-lite.mmdb"), "file"),
      cloudflareCidrs: model.settings.security.trustedProxies.cloudflare && files.exists(cloudflare, "file")
        ? z.array(Cidr).max(10000).parse(JSON.parse(files.readText(cloudflare)) as unknown) : [] };
  };
  const logger = deps.logger ?? createLogger("config-engine");
  const observation = deps.observation ?? reloadObservation;
  observation.prepare();
  const root = join(paths.dataDir, "nginx");
  files.mkdir(root);
  const streamBans = join(root, "stream-bans.conf");
  const replaceBans = (content: string) => {
    const temporary = join(root, `.stream-bans-${randomUUID()}`);
    try { files.writeText(temporary, content, true); files.rename(temporary, streamBans); }
    finally { files.remove(temporary); }
  };
  if (!files.exists(streamBans, "file")) replaceBans(STREAM_BANS_HEADER);
  files.mkdir(join(paths.dataDir, "acme/webroot"));
  let current = db.query<{ id: number }>("SELECT id FROM config_generations WHERE status = 'applied' ORDER BY id DESC LIMIT 1")[0]?.id ?? null;
  let lastApply: ApplyResult | null = null;
  let busy = false;
  let queue: Promise<unknown> = Promise.resolve();
  const appliedListeners = new Set<(trigger: string) => Promise<void>>();
  const reconciler = createReconciler({ db, files, root, logger, ...(deps.events ? { events: deps.events } : {}), current: () => current, busy: () => busy });
  const generations = () => db.query("SELECT * FROM config_generations ORDER BY id DESC").map((row) => GenerationSchema.parse(camelRow(row)));
  const mark = (generation: number, status: Generation["status"], output: string, error: string | null) => {
    db.execute("UPDATE config_generations SET status = ?, nginx_test_output = ?, error = ? WHERE id = ?", [status, bounded(output), error === null ? null : bounded(error), generation]);
  };
  const testConfiguration = () => processes.run([paths.nginxBinary, "-t", "-e", "stderr", "-c", paths.nginxTestConfig],
    { env: { TZ: "UTC" }, timeoutMs: 5000, maxOutputBytes: 32768 });
  const writeGeneration = (directory: string, rendered: RenderedFiles) => {
    files.mkdir(join(directory, "http")); files.mkdir(join(directory, "stream"));
    for (const [path, content] of rendered) {
      const destination = join(directory, relativeFile.parse(path));
      files.mkdir(dirname(destination));
      files.writeText(destination, content, true);
    }
  };
  const checkDirectory = generationDirectory(root, CHECK_GENERATION);
  const endCheck = () => {
    if (current !== null) files.replaceSymlink(`gen-${current}`, join(root, "testing"));
    files.remove(checkDirectory, true);
  };
  if (files.exists(checkDirectory)) endCheck();
  const prune = () => {
    const keep = new Set(generations().filter((entry) => entry.status !== "failed" && entry.id !== current)
      .slice(0, current === null ? 10 : 9).map((entry) => entry.id));
    if (current !== null) keep.add(current);
    for (const name of files.list(root)) {
      const match = /^gen-([1-9][0-9]*)$/.exec(name);
      if (match?.[1] && !keep.has(Number(match[1]))) files.remove(generationDirectory(root, IdSchema.parse(Number(match[1]))), true);
    }
  };
  const verify = async (pid: number, previousWorkers: number[], before: Buffer): Promise<void> => {
    const deadline = performance.now() + (deps.verificationMs ?? 5000);
    let newWorkers = false;
    let fatalLog = false;
    do {
      const state = supervisor.status();
      if (!state.running || state.pid !== pid) throw new Error("nginx master changed during reload");
      const log = observation.errorLog();
      if (log.length < before.length || !log.subarray(0, before.length).equals(before)) throw new Error("nginx error log rotated during verification");
      if (/\[(?:emerg|alert)\]/.test(log.subarray(before.length).toString("utf8"))) fatalLog = true;
      newWorkers = observation.workers(pid).some((worker) => !previousWorkers.includes(worker));
      if (performance.now() >= deadline) break;
      await new Promise((resolve) => setTimeout(resolve, Math.min(50, Math.max(1, deadline - performance.now()))));
    } while (true);
    if (fatalLog) throw new Error("nginx emitted [emerg] or [alert] after reload");
    if (!newWorkers) throw new Error("nginx worker generation did not change within verification window");
  };
  const perform = async (trigger: string, actor: Principal, startup: boolean): Promise<ApplyResult> => {
    z.string().min(1).max(256).parse(trigger);
    z.enum(["user", "api_token", "system"]).parse(actor.kind);
    if (actor.userId !== undefined) IdSchema.parse(actor.userId);
    let generation: number | undefined;
    let output = "";
    let flipped = false;
    const previous = current;
    try {
      if (!startup && current === null) throw new Error("Initial generation must be established before apply");
      const model = renderModel();
      if (model.settings.security.geoip.enabled && !model.geoipAvailable && [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts, ...model.streams].some((host) => host.enabled && host.geoMode !== "off")) {
        logger.warn("GeoIP database unavailable; country rules skipped");
      }
      const canonical = renderGeneration(model);
      const hash = sha256(JSON.stringify([...canonical]));
      const old = current === null ? undefined : generations().find((entry) => entry.id === current);
      const drift = reconciler.check();
      if (old?.hash === hash && !drift.detected) {
        if (!startup) await crowdsec?.afterApply(model);
        return { generationId: current, status: "unchanged" };
      }
      busy = true;
      db.execute("INSERT INTO config_generations(created_at, trigger, actor_type, actor_id, hash, status) VALUES (?, ?, ?, ?, ?, 'failed')",
        [new Date().toISOString(), trigger, actor.kind, actor.userId ?? null, hash]);
      generation = IdSchema.parse(db.query<{ id: number }>("SELECT last_insert_rowid() AS id")[0]?.id);
      const rendered = renderGeneration({ ...model, generationId: generation });
      const directory = generationDirectory(root, generation);
      writeGeneration(directory, rendered);
      for (const [path, content] of rendered) {
        db.execute("INSERT INTO config_generation_files(generation_id, path, sha256) VALUES (?, ?, ?)", [generation, path, sha256(content)]);
      }
      deps.audit?.record({ actor, action: "nginx.apply", objectType: "generation", objectId: generation,
        summary: "Rendered nginx configuration", diff: [...rendered].map(([path, content]) => ({ path, sha256: sha256(content) })) });
      files.replaceSymlink(`gen-${generation}`, join(root, "testing"));
      const result = await testConfiguration();
      output = bounded(result.stdout + result.stderr);
      if (result.exitCode !== 0) {
        mark(generation, "failed", output, "nginx_rejected");
        if (previous !== null) files.replaceSymlink(`gen-${previous}`, join(root, "testing"));
        files.remove(directory, true);
        logger.warn("nginx candidate rejected", { generationId: generation });
        return { generationId: generation, status: "failed", error: "nginx_rejected", nginxTestOutput: output };
      }
      const state = supervisor.status();
      if (!startup && (!state.running || state.pid === null)) throw new Error("nginx is not running");
      const before = startup ? Buffer.alloc(0) : observation.errorLog();
      const workers = startup || state.pid === null ? [] : observation.workers(state.pid);
      files.replaceSymlink(`gen-${generation}`, join(root, "current"));
      flipped = true;
      if (!startup) {
        if (!await supervisor.reload()) throw new Error("nginx reload rejected");
        await verify(IdSchema.parse(state.pid), workers, before);
      }
      if (!startup) await crowdsec?.afterApply(model);
      mark(generation, "applied", output, null);
      if (previous !== null) db.execute("UPDATE config_generations SET status = 'superseded' WHERE id = ?", [previous]);
      current = generation;
      logger.info("nginx generation applied", { generationId: generation, trigger });
      return { generationId: generation, status: "applied", nginxTestOutput: output };
    } catch (error) {
      let message = bounded(String(error));
      if (generation === undefined) return { generationId: null, status: "failed", error: message };
      if (flipped && previous !== null) {
        try {
          files.replaceSymlink(`gen-${previous}`, join(root, "current"));
          files.replaceSymlink(`gen-${previous}`, join(root, "testing"));
          if (!startup) {
            const state = supervisor.status();
            const before = observation.errorLog();
            const workers = observation.workers(IdSchema.parse(state.pid));
            if (!await supervisor.reload()) throw new Error("rollback reload rejected");
            await verify(IdSchema.parse(state.pid), workers, before);
          }
        } catch (rollbackError) { message = bounded(`${message}; rollback failed: ${String(rollbackError)}`); }
        mark(generation, "rolled_back", output, message);
        logger.error("nginx generation rolled back", { generationId: generation, error: message });
        return { generationId: generation, status: "rolled_back", error: message, nginxTestOutput: output };
      }
      mark(generation, "failed", output, message);
      if (!flipped) {
        if (previous !== null) files.replaceSymlink(`gen-${previous}`, join(root, "testing"));
        files.remove(generationDirectory(root, generation), true);
      }
      logger.error("nginx generation failed", { generationId: generation, error: message });
      return { generationId: generation, status: "failed", error: message, nginxTestOutput: output };
    } finally {
      if (generation !== undefined) {
        try { prune(); } catch (error) { logger.warn("nginx generation cleanup failed", { error: String(error) }); }
      }
      busy = false; reconciler.refresh();
    }
  };
  const enqueue = (trigger: string, actor: Principal, startup: boolean) => {
    const result = queue.then(() => perform(trigger, actor, startup)).then((result) => {
      if (result.status === "failed") emitSafely(deps.events, logger, () => configApplyFailed(result.generationId, trigger, result.error));
      if (result.status === "rolled_back") emitSafely(deps.events, logger, () => configRolledBack(result.generationId, trigger, result.error));
      lastApply = result; return result;
    });
    queue = result.catch(() => {});
    return result;
  };
  const reloadBans = async () => {
    const state = supervisor.status();
    if (!state.running || state.pid === null) throw new Error("nginx is not running");
    const before = observation.errorLog(), workers = observation.workers(state.pid);
    if (!await supervisor.reload()) throw new Error("nginx reload rejected");
    await verify(state.pid, workers, before);
  };
  const performStreamBans = async (content: string): Promise<boolean> => {
    const count = validateStreamBans(content);
    const previous = files.readText(streamBans);
    if (previous === content) return false;
    if (current === null) throw new Error("Initial generation must be established before stream bans");
    busy = true;
    let replaced = false;
    try {
      replaceBans(content); replaced = true;
      const result = await testConfiguration();
      if (result.exitCode !== 0) throw new Error("nginx rejected stream bans");
      await reloadBans();
      logger.info("nginx stream bans applied", { entries: count });
      return true;
    } catch (error) {
      let message = bounded(String(error));
      if (replaced) {
        try { replaceBans(previous); await reloadBans(); }
        catch (rollbackError) { message = bounded(`${message}; rollback failed: ${String(rollbackError)}`); }
      }
      throw new Error(message);
    } finally { busy = false; reconciler.refresh(); }
  };
  const performCheck = async <T>(work: () => T): Promise<CheckResult<T>> => {
    if (current === null) throw new Error("Initial generation must be established before a check");
    let value: T, model: ReturnType<typeof renderModel>;
    db.execute("BEGIN IMMEDIATE");
    try { value = work(); model = renderModel(); } finally { db.execute("ROLLBACK"); }
    let rendered: RenderedFiles;
    try { rendered = renderGeneration({ ...model, ...withoutPendingCertificates(model), generationId: CHECK_GENERATION }); }
    catch (error) { return { value, accepted: false, output: bounded(String(error)) }; }
    files.remove(checkDirectory, true);
    try {
      writeGeneration(checkDirectory, rendered);
      files.replaceSymlink(`gen-${CHECK_GENERATION}`, join(root, "testing"));
      const result = await testConfiguration();
      return { value, accepted: result.exitCode === 0, output: bounded(result.stdout + result.stderr) };
    } finally { endCheck(); }
  };
  return {
    check<T>(work: () => T) {
      const result = queue.then(() => performCheck(work));
      queue = result.catch(() => {});
      return result;
    },
    async ensureInitialGeneration() {
      const result = await enqueue("startup", system, true);
      if (result.status === "failed" && (current === null || reconciler.check().detected)) throw new Error(`${result.error ?? "Initial nginx generation failed"}: ${result.nginxTestOutput ?? ""}`);
      reconciler.start();
    },
    async apply(trigger, actor) {
      const result = await enqueue(trigger, actor, false);
      for (const listener of appliedListeners) await listener(trigger);
      return result;
    },
    applyStreamBans(content) {
      const result = queue.then(() => performStreamBans(content));
      queue = result.catch(() => {});
      return result;
    },
    onApplied(listener) { appliedListeners.add(listener); return () => { appliedListeners.delete(listener); }; },
    status() {
      const { running, pid, restarts } = supervisor.status();
      return { running, pid, restarts, currentGeneration: current, lastApply, drift: reconciler.check() };
    },
    renderPreview: () => {
      const result = renderGeneration(renderModel());
      result.delete("crowdsec/bouncer.conf");
      return Promise.resolve(result);
    },
    listGenerations: generations,
    generationFiles(value) {
      const generation = IdSchema.parse(value);
      if (!generations().some((entry) => entry.id === generation)) return undefined;
      const directory = generationDirectory(root, generation);
      const result = files.exists(directory) ? readGeneration(files, directory) : undefined;
      result?.delete("crowdsec/bouncer.conf");
      return result;
    },
    close: () => reconciler.close(),
    connectCrowdsec(runtime) { crowdsec = runtime; },
  };
}
