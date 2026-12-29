import { z } from "@npc/shared";
import type { IntelSource } from "@npc/shared";
import { APP_VERSION } from "../version";
import type { Package, Shipped } from "./inventory";
import { sourceComponent, urls } from "./sources";
import type { Source } from "./sources";
import type { Requester, Reply } from "./request";
import { SourceError } from "./request";
import type { Extraction, AdvisoryFinding } from "./extractors/common";
import * as github from "./extractors/github";
import * as nginx from "./extractors/nginx";
import * as openssl from "./extractors/openssl";
import * as osv from "./extractors/osv";
import * as nvd from "./extractors/nvd";
import * as hub from "./extractors/hub";
import * as dbip from "./extractors/dbip";
import * as cloudflare from "./extractors/cloudflare";
import * as manifest from "./extractors/manifest";
import * as apkindex from "./extractors/apkindex";

export const SourceCache = z.object({ ids: z.array(z.string()).max(10000).optional(), seen: z.array(z.string()).max(10000).optional(),
  hub: z.record(z.string(), z.string()).optional(), body: z.string().max(65536).optional(), successfulAt: z.string().optional(),
  versions: z.string().optional(), appVersion: z.string().optional() });
export type SourceState = z.infer<typeof SourceCache>;
export interface PollResult extends Extraction { reply: Reply; cache: SourceState; status: "ok" | "not_modified" | "skipped";
  matches?: { finding: AdvisoryFinding; version: string }[]; added?: string[]; changed?: string[]; vpatches?: string[] }
export async function poll(deps: Parameters<typeof pollSource>[0]): Promise<PollResult> {
  try {
    const result = await pollSource(deps);
    if (result.status !== "skipped") result.cache.appVersion = APP_VERSION;
    return result;
  }
  catch (error) {
    if (deps.signal.aborted) throw new SourceError("cancelled");
    throw error instanceof SourceError ? error : new SourceError("validation");
  }
}
async function pollSource(deps: { source: Source; row: IntelSource; cache: SourceState; shipped: Shipped[]; packages: Package[];
  now: () => Date; request: Requester; signal: AbortSignal; githubToken: string | null; nvdKey: string | null; nvdWait: () => Promise<void> }): Promise<PollResult> {
  const { source, row, signal } = deps;
  const cache = structuredClone(deps.cache);
  const current = cache.appVersion === APP_VERSION;
  const shipped = deps.shipped.find((item) => sourceComponent(item.component) === source.component);
  const context = { component: source.component, version: shipped?.version ?? "unknown", url: source.url, now: deps.now() };
  const unchanged = { bytes: null, etag: row.etag, lastModified: row.lastModified };
  if (!shipped && !["osv", "crowdsec_hub", "manifest", "alpine_apkindex"].includes(source.kind)) return { reply: unchanged, cache, status: "skipped" };
  if (!current) { delete cache.seen; delete cache.successfulAt; }
  const get = (format: "json" | "html" | "text" | "head" | "archive", limitBytes?: number) => deps.request({ url: source.url, format, signal,
    ...(current ? { etag: row.etag, lastModified: row.lastModified } : {}), ...(limitBytes ? { limitBytes } : {}),
    ...(source.kind === "manifest" ? { manifest: true } : {}),
    ...(source.repo && deps.githubToken ? { headers: { Authorization: `Bearer ${deps.githubToken}` } } : {}) });
  switch (source.kind) {
    case "alpine_apkindex": {
      const reply = await get("archive", apkindex.compressedLimit);
      return { reply, cache, status: reply.bytes ? "ok" : "not_modified", ...(reply.bytes ? apkindex.extract(reply.bytes, context) : {}) };
    }
    case "github_releases": case "github_tags": {
      const reply = await get("json"); return { reply, cache, status: reply.bytes ? "ok" : "not_modified", ...(reply.bytes ? github.extract(reply.bytes, { ...context, source }) : {}) };
    }
    case "nginx_advisories": {
      const reply = await get("html"); return { reply, cache, status: reply.bytes ? "ok" : "not_modified", ...(reply.bytes ? nginx.extract(reply.bytes, context) : {}) };
    }
    case "openssl_secjson": {
      const reply = await get("html");
      if (reply.bytes) cache.ids = openssl.index(reply.bytes);
      if (!cache.ids) throw new Error("Missing cached OpenSSL index");
      const seen = new Set(cache.seen ?? []), advisories: AdvisoryFinding[] = [];
      const pending = cache.ids.filter((name) => !seen.has(name)).slice(0, 20);
      for (const name of pending) {
        if (!/^cve-\d{4}-\d{4,7}\.json$/.test(name)) throw new Error("Invalid cached OpenSSL CVE name");
        const url = urls.openssl + name;
        const detail = await deps.request({ url, format: "json", signal });
        if (!detail.bytes) throw new Error("Missing OpenSSL CVE body");
        const result = openssl.extract(detail.bytes, { ...context, url });
        if (result.advisories?.[0]?.id.toLowerCase() !== name.slice(0, -5)) throw new Error("OpenSSL CVE identity mismatch");
        advisories.push(...result.advisories ?? []); seen.add(name);
      }
      cache.seen = [...seen];
      return { reply, cache, advisories, status: reply.bytes || pending.length ? "ok" : "not_modified" };
    }
    case "osv": {
      const matches: { finding: AdvisoryFinding; version: string }[] = [];
      const details = new Map<string, Uint8Array>();
      for (let offset = 0; offset < deps.packages.length; offset += 100) {
        const packages = deps.packages.slice(offset, offset + 100);
        const reply = await deps.request({ url: urls.osv, format: "osv", signal,
          body: JSON.stringify({ queries: packages.map((item) => ({ package: item.ecosystem.startsWith("Alpine:") ?
            { ecosystem: item.ecosystem, name: item.name } : { purl: item.purl }, version: item.version })) }) });
        if (!reply.bytes) throw new Error("Missing OSV batch body");
        const rows = osv.batch(reply.bytes, packages.length);
        for (const [index, ids] of rows.entries()) {
          const item = packages.at(index); if (!item) throw new Error("OSV batch count mismatch");
          for (const id of ids) {
            let bytes = details.get(id);
            if (!bytes) {
              if (details.size >= 500) throw new Error("OSV detail budget exceeded");
              const reply = await deps.request({ url: urls.osvDetail + encodeURIComponent(id), format: "osv", signal });
              if (!reply.bytes) throw new Error("Missing OSV detail body");
              bytes = reply.bytes; details.set(id, bytes);
            }
            const extracted = osv.extract(bytes, { ...context, component: item.component, version: item.version, purl: item.purl, packageName: item.name, ecosystem: item.ecosystem });
            if (extracted.advisories?.some((finding) => finding.id !== osv.advisoryId(id))) throw new Error("OSV identity mismatch");
            matches.push(...(extracted.advisories ?? []).map((finding) => ({ finding, version: item.version })));
          }
        }
      }
      return { reply: unchanged, cache, status: deps.packages.length ? "ok" : "skipped", matches };
    }
    case "nvd": {
      if (!source.cpe) throw new Error("NVD CPE mapping missing");
      const version = context.version.replace(/^(?:pcre2-|openssl-|v)/, "");
      const advisories: AdvisoryFinding[] = [];
      const versions = JSON.stringify(deps.shipped.map((item) => [item.component, item.version]));
      let start = 0;
      const windowEnd = deps.now();
      for (let pages = 0; ; pages++) {
        if (pages >= 20) throw new Error("NVD pagination budget exceeded");
        await deps.nvdWait();
        const target = new URL(urls.nvd);
        target.searchParams.set("cpeName", `${source.cpe}:${version}:*:*:*:*:*:*:*`);
        target.searchParams.set("resultsPerPage", "100"); target.searchParams.set("startIndex", String(start));
        const now = windowEnd;
        if (cache.successfulAt && cache.versions === versions && now.getTime() - Date.parse(cache.successfulAt) < 119 * 86400000) {
          target.searchParams.set("lastModStartDate", new Date(Date.parse(cache.successfulAt) - 1000).toISOString());
          target.searchParams.set("lastModEndDate", now.toISOString());
        }
        const reply = await deps.request({ url: target.href, format: "json", signal, ...(deps.nvdKey ? { headers: { apiKey: deps.nvdKey } } : {}) });
        if (!reply.bytes) throw new Error("Missing NVD body");
        const result = nvd.extract(reply.bytes, { ...context, version, cpe: source.cpe });
        advisories.push(...result.advisories ?? []);
        if (result.nextIndex === null) break;
        start = result.nextIndex;
      }
      cache.successfulAt = windowEnd.toISOString(); cache.versions = versions;
      return { reply: unchanged, cache, status: "ok", advisories };
    }
    case "crowdsec_hub": {
      const reply = await get("json", 8 * 1024 * 1024);
      if (!reply.bytes) return { reply, cache, status: "not_modified" };
      const result = hub.extract(reply.bytes, { ...context, ...(cache.hub ? { previous: cache.hub } : {}) });
      cache.hub = result.items;
      return { reply, cache, status: "ok", added: result.added, changed: result.changed, vpatches: result.vpatches };
    }
    case "dbip": {
      const reply = await get("head"); return { reply, cache, status: reply.bytes ? "ok" : "not_modified", ...(reply.bytes ? dbip.extract(reply.bytes, context) : {}) };
    }
    case "cloudflare": {
      const reply = await get("text");
      if (!reply.bytes) return { reply, cache, status: "not_modified" };
      const result = cloudflare.extract(reply.bytes, { ...context, ...(cache.body ? { previous: cache.body } : {}) });
      cache.body = result.body;
      return { reply, cache, status: "ok", releases: result.releases ?? [] };
    }
    case "manifest": {
      const reply = await get("json"); return { reply, cache, status: reply.bytes ? "ok" : "not_modified", ...(reply.bytes ? manifest.extract(reply.bytes, context) : {}) };
    }
  }
}
