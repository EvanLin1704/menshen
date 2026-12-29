import { join } from "node:path";
import { Cidr, TrustedProxiesStatusSchema, z } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import { readSecuritySettings } from "../settings";
import type { Fetch } from "./common";
import { atomicFile, download } from "./download";

const Cache = z.array(Cidr).max(10000);
export function parseProxyList(text: string): string[] {
  const lines = text.trim().split(/\r?\n/).map((line) => line.trim());
  if (lines.some((line) => !line.includes("/"))) throw new Error("Proxy list must contain CIDRs");
  const parsed = Cache.min(1).safeParse(lines);
  if (!parsed.success) throw new Error("Invalid proxy list");
  return parsed.data;
}
export function createTrustedProxies(deps: { files: FileSystem; db: DatabaseConnection; dataDir: string; fetch: Fetch; now: () => Date; signal: AbortSignal }) {
  const path = join(deps.dataDir, "trusted-proxies/cloudflare.json");
  const cached = () => {
    if (!deps.files.exists(path)) return [];
    if (deps.files.fileSize(path) > 1024 * 1024) throw new Error("Proxy cache exceeds size limit");
    return Cache.parse(JSON.parse(deps.files.readText(path)) as unknown);
  };
  const status = () => TrustedProxiesStatusSchema.parse({ ...readSecuritySettings(deps.db).trustedProxies, cloudflareCount: cached().length });
  return { status, cidrs: cached, async refresh(beforeActivate: () => Promise<void> = () => Promise.resolve()) {
    const signal = AbortSignal.any([deps.signal, AbortSignal.timeout(60000)]);
    const lists: string[] = [];
    for (const family of ["v4", "v6"]) {
      const bytes = await download(deps.fetch, `https://www.cloudflare.com/ips-${family}`, 512 * 1024, signal);
      if (!bytes) throw new Error("Cloudflare list unavailable");
      const entries = parseProxyList(bytes.toString("utf8"));
      if (entries.some((entry) => entry.includes(":") !== (family === "v6"))) throw new Error("Cloudflare address family mismatch");
      lists.push(...entries);
    }
    const entries = Cache.parse([...new Set(lists)]);
    await beforeActivate();
    signal.throwIfAborted();
    const metadata = { ...readSecuritySettings(deps.db).trustedProxies, cloudflareUpdatedAt: deps.now().toISOString() };
    const before = deps.files.exists(path) ? deps.files.readFile(path) : null;
    atomicFile(deps.files, path, Buffer.from(JSON.stringify(entries)));
    try { deps.db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = 'security.trusted_proxies'", [JSON.stringify(metadata), metadata.cloudflareUpdatedAt]); }
    catch (error) { if (before) atomicFile(deps.files, path, before); else deps.files.remove(path); throw error; }
    return status();
  } };
}
