import { SecurityStatusSchema, z } from "@npc/shared";
import { join } from "node:path";
import { createCrsCatalogue } from "../crowdsec/crs-catalogue";
import { crsDirectory } from "../crowdsec/crs-layout";
import { readSecuritySettings } from "../settings";
import { createWafCatalogue } from "./waf-catalogue";
export { SecurityStatusSchema };
import type { CrowdsecArea } from "../crowdsec/area";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import type { AuditService } from "../auth";
import type { ConfigEngine } from "../nginx/engine";
import type { Config } from "../paths";
import { ApiError } from "../hosts/http";
import { createSettingsFollowups } from "../settings/followups";
import type { createSettingsStore } from "../settings/service";
import { createCscli } from "../crowdsec/cscli";
import { activeDecisionRows, createDecisions } from "./decisions";
import { createAlerts } from "./alerts";
import { createAllowlists } from "./allowlists";
import { createHub } from "./hub";
import { createAppsecRules } from "./appsecRules";
import { createGeoip } from "./geoip";
import { createTrustedProxies } from "./trustedProxies";
import { createExclusions } from "./exclusions";
import type { Fetch } from "./common";
import type { ProcessAdapter } from "../adapters/spawn";
import type { Logger } from "../adapters/logger";
import { createStreamBansRefresher } from "./stream-bans";
import { createIps } from "./ips";
import { createIpsSwitch } from "./ips-switch";

export type SecurityRuntime = Pick<CrowdsecArea, "cscli" | "applyAppsec" | "status" | "upgradeHub" | "registerCapi" | "renderContext">;
export function createSecurityArea(deps: { db: DatabaseConnection; files: FileSystem; config: Config; spawn: ProcessAdapter;
  audit: AuditService; engine: ConfigEngine; logger: Logger; settings: ReturnType<typeof createSettingsStore>; now: () => Date; fetch?: Fetch }) {
  let runtime: SecurityRuntime | undefined;
  let closed = false;
  const abort = new AbortController();
  const crowdsec = () => {
    if (closed) throw new ApiError(409, "conflict", "Security area is shutting down");
    if (!runtime) throw new Error("CrowdSec runtime not connected");
    return runtime;
  };
  const cscli = new Proxy(createCscli({ processes: deps.spawn, paths: deps.config }), {
    get(_target, key): unknown { return Reflect.get(crowdsec().cscli, key) as unknown; },
  });
  const streamBans = createStreamBansRefresher({ cscli, engine: deps.engine, logger: deps.logger,
    active: () => !closed && (runtime?.renderContext().enabled ?? false) &&
      deps.db.query("SELECT id FROM streams WHERE enabled = 1 AND crowdsec_bans = 1 LIMIT 1").length > 0 });
  const decisions = createDecisions(cscli, deps.now, () => streamBans.refresh());
  const alerts = createAlerts(cscli, deps.db, deps.now);
  const allowlists = createAllowlists(cscli, deps.now);
  const rules = createAppsecRules(cscli, deps.now);
  const crs = createCrsCatalogue(deps.files, () => crsDirectory(deps.files, deps.config.crowdsecDir) ?? join(deps.config.crowdsecDir, "data"));
  const catalogue = createWafCatalogue({ rules, alerts, now: deps.now, crs,
    paranoiaLevel: () => readSecuritySettings(deps.db).paranoiaLevel });
  const hub = createHub({ ...deps, root: deps.config.crowdsecDir, crowdsec: { cscli, upgradeHub: () => crowdsec().upgradeHub() }, invalidate: () => rules.invalidate() });
  const downloads = { ...deps, dataDir: deps.config.dataDir, fetch: deps.fetch ?? fetch, signal: abort.signal };
  const geoip = createGeoip(downloads);
  const ips = createIps({ ...downloads, cscli, power: createIpsSwitch(downloads) });
  const trustedProxies = createTrustedProxies(downloads);
  const exclusions = createExclusions({ ...deps, crowdsec });
  return { decisions, alerts, allowlists, hub, rules, catalogue, crs, geoip, ips, trustedProxies, exclusions, streamBans,
    settingsFollowups: createSettingsFollowups({ ...deps, store: deps.settings, crowdsecDir: deps.config.crowdsecDir, crowdsec }),
    connectCrowdsec(area: SecurityRuntime) { runtime = area; },
    tuningApplied: () => crsDirectory(deps.files, deps.config.crowdsecDir) !== null,
    close() { closed = true; abort.abort(); },
    async status() {
      const runtimeStatus = crowdsec().status();
      const [active, recent, hubStatus] = await Promise.all([cscli.decisionsRaw(), cscli.alertsCount({ sinceSeconds: 86400 }), hub.status()]);
      const hosts = { off: 0, detect: 0, block: 0 };
      const rows = deps.db.query("SELECT waf_mode FROM proxy_hosts UNION ALL SELECT waf_mode FROM redirection_hosts UNION ALL SELECT waf_mode FROM dead_hosts");
      for (const row of rows) {
        const mode = z.enum(["off", "detect", "block"]).parse(row.waf_mode);
        if (mode === "off") hosts.off++; else if (mode === "detect") hosts.detect++; else hosts.block++;
      }
      const proxies = trustedProxies.status();
      return SecurityStatusSchema.parse({ ...runtimeStatus, activeDecisions: activeDecisionRows(active).length,
        alertsLast24h: recent,
        hosts, hubUpgradableCount: hubStatus.items.filter((item) => item.status === "upgradable").length,
        geoip: geoip.status(), trustedProxies: proxies,
        trustedProxiesCount: new Set([...proxies.manual, ...(proxies.cloudflare ? trustedProxies.cidrs() : [])]).size });
    },
  };
}
export type SecurityArea = ReturnType<typeof createSecurityArea>;
