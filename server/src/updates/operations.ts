import { join } from "node:path";
import { createHash } from "node:crypto";
import { Cidr, z } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import type { SecurityArea } from "../security/area";
import type { IntelArea } from "../intel/area";
import { SourceCache } from "../intel/poll";
import type { ConfigEngine } from "../nginx/engine";
import { atomicFile } from "../security/download";
import { readSecuritySettings, readUpdatesSettings } from "../settings/service";
import type { UpdateOperations, UpdateResult } from "./scheduler";
import { systemPrincipal } from "./scheduler";

const Edition = z.string().regex(/^\d{4}-(?:0[1-9]|1[0-2])$/);
const canonical = (entries: string[]) => [...new Set(entries)].sort().join("\n");
const vpatch = (name: string) => /(?:^|\/)vpatch-CVE-\d{4}-\d{4,7}(?:$|-)/i.test(name);

export function createUpdateOperations(deps: {
  security: Pick<SecurityArea, "hub" | "geoip" | "trustedProxies"> & { ips: Pick<SecurityArea["ips"], "update" | "enabled"> }; intel: Pick<IntelArea, "store" | "refresh">; engine: Pick<ConfigEngine, "apply">;
  db: DatabaseConnection; files: FileSystem; dataDir: string; now: () => Date; logger?: Logger;
}): UpdateOperations {
  const refreshIntel = () => { try { deps.intel.refresh(); } catch { deps.logger?.warn("Intelligence refresh after automatic data update failed"); } };
  const guard = (job: "hub" | "geoip" | "cloudflare" | "ips", signal: AbortSignal) => {
    signal.throwIfAborted();
    const updates = readUpdatesSettings(deps.db), security = readSecuritySettings(deps.db);
    const on = job === "hub" ? updates.autoApply.hubRules : job === "ips" ? updates.autoApply.ipsRules && deps.security.ips.enabled() : job === "geoip" ? updates.autoApply.geoip && security.geoip.enabled :
      updates.autoApply.cloudflare && security.trustedProxies.cloudflare;
    if (!on) throw new Error("Automatic update disabled before activation");
  };
  const snapshot = (job: "geoip" | "cloudflare") => {
    const path = join(deps.dataDir, job === "geoip" ? "geoip/dbip-country-lite.mmdb" : "trusted-proxies/cloudflare.json");
    const key = job === "geoip" ? "security.geoip" : "security.trusted_proxies";
    if (deps.files.exists(path) && deps.files.fileSize(path) > (job === "geoip" ? 20 * 1024 * 1024 : 1024 * 1024)) throw new Error("Data snapshot exceeds limit");
    const bytes = deps.files.exists(path) ? deps.files.readFile(path) : null;
    const row = z.object({ value: z.string(), updated_at: z.string() }).parse(deps.db.query("SELECT value, updated_at FROM settings WHERE key = ?", [key])[0]);
    const fingerprint = () => {
      const settings = readSecuritySettings(deps.db);
      const metadata = job === "geoip" ? [settings.geoip.edition, settings.geoip.updatedAt] : [settings.trustedProxies.cloudflareUpdatedAt];
      return JSON.stringify([metadata, deps.files.exists(path) ? createHash("sha256").update(deps.files.readFile(path)).digest("hex") : null]);
    };
    let published: string | undefined;
    return { seal() { published = fingerprint(); }, restore() {
      if (published !== undefined && fingerprint() !== published) throw new Error("Concurrent data activation superseded automatic update");
      if (bytes) atomicFile(deps.files, path, bytes); else deps.files.remove(path);
      const old = readSecuritySettings(deps.db), before: unknown = JSON.parse(row.value);
      const fields = job === "geoip" ? z.object({ edition: z.string().nullable(), updatedAt: z.string().nullable() }).parse(before) :
        z.object({ cloudflareUpdatedAt: z.string().nullable() }).parse(before);
      const metadata = { ...(job === "geoip" ? old.geoip : old.trustedProxies), ...fields };
      deps.db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = ?", [JSON.stringify(metadata), row.updated_at, key]);
    } };
  };
  const apply = async (job: "geoip" | "cloudflare", signal: AbortSignal, activate: (before: () => Promise<void>) => Promise<void>,
    describe: () => UpdateResult): Promise<UpdateResult> => {
    let saved: ReturnType<typeof snapshot> | undefined;
    try {
      await activate(() => { guard(job, signal); saved = snapshot(job); return Promise.resolve(); });
      saved?.seal();
      guard(job, signal);
      const result = describe();
      if (result.outcome === "unchanged") return result;
      const applied = await deps.engine.apply(`updates.auto_apply.${job}`, systemPrincipal);
      if (applied.status !== "applied" && applied.status !== "unchanged") throw new Error("Automatic data configuration apply failed");
      guard(job, signal);
      refreshIntel();
      return result;
    } catch {
      if (!saved) return { outcome: "failed" };
      try { saved.restore(); return { outcome: "rolled_back" }; }
      catch { return { outcome: "failed" }; }
    }
  };
  return {
    async ips(signal) {
      guard("ips", signal);
      return deps.security.ips.update({ signal, beforeActivate: () => { guard("ips", signal); return Promise.resolve(); } });
    },
    async hub(signal) {
      guard("hub", signal);
      const before = await deps.security.hub.status();
      guard("hub", signal);
      const update = await deps.security.hub.operate(false);
      if (update.outcome === "failed" || update.outcome === "rolled_back") return { outcome: update.outcome };
      guard("hub", signal);
      const updated = await deps.security.hub.status();
      if (update.outcome === "unchanged" && !updated.items.some((item) => item.status === "upgradable")) return { outcome: "unchanged" };
      guard("hub", signal);
      const upgrade = await deps.security.hub.operate(true);
      if (upgrade.outcome === "failed" || upgrade.outcome === "rolled_back") return { outcome: upgrade.outcome };
      refreshIntel();
      const key = (item: { type: string; name: string }) => `${item.type}/${item.name}`;
      const earlier = new Map(before.items.filter((item) => item.status !== "not_installed").map((item) => [key(item), item.localVersion]));
      const after = await deps.security.hub.status();
      const cveRules = after.items.filter((item) => item.status !== "not_installed" && vpatch(item.name) &&
        (!earlier.has(key(item)) || earlier.get(key(item)) !== item.localVersion)).map((item) => item.name);
      return { outcome: "applied", changed: upgrade.changed, cveRules };
    },
    async geoip(signal) {
      guard("geoip", signal);
      const source = deps.intel.store.source("dbip");
      if (!source || !["ok", "not_modified"].includes(source.lastStatus) || !source.lastModified) return { outcome: "unchanged" };
      const edition = Edition.parse(/dbip-country-lite-(\d{4}-\d{2})\.mmdb\.gz$/.exec(source.url)?.[1]);
      const active = deps.security.geoip.status();
      if (active.edition && Edition.parse(active.edition) >= edition) return { outcome: "unchanged" };
      if (!deps.intel.store.allReleases().some((row) => row.component === "geoip" && row.version === edition)) return { outcome: "unchanged" };
      return apply("geoip", signal, async (before) => {
        await deps.security.geoip.update(before);
        if (deps.security.geoip.status().edition !== edition) throw new Error("Published GeoIP edition unavailable");
      }, () => ({ outcome: "applied", edition }));
    },
    async cloudflare(signal) {
      guard("cloudflare", signal);
      const before = canonical(deps.security.trustedProxies.cidrs());
      const rows = ["cloudflare.v4", "cloudflare.v6"].map((name) => ({ source: deps.intel.store.source(name),
        cache: deps.intel.store.cache(`source.${name}`, SourceCache) }));
      if (rows.every(({ source, cache }) => source?.lastCheckedAt && ["ok", "not_modified"].includes(source.lastStatus) &&
        deps.now().getTime() - Date.parse(source.lastCheckedAt) < 86400000 && cache?.body)) {
        const known = Cidr.array().max(2000).parse(rows.flatMap(({ cache }) => cache?.body?.split("\n") ?? []));
        if (canonical(known) === before) return { outcome: "unchanged" };
      }
      return apply("cloudflare", signal, async (activate) => { await deps.security.trustedProxies.refresh(activate); },
        () => ({ outcome: canonical(deps.security.trustedProxies.cidrs()) === before ? "unchanged" : "applied" }));
    },
  };
}
