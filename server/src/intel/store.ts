import { AdvisorySchema, AdvisoryPageSchema, IntelSourceSchema, ReleaseSchema, ReleasePageSchema, z } from "@npc/shared";
import type { Advisory, AdvisoryQuery, AdvisoryUpdate, IntelSource, ReleaseQuery } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { transaction } from "../auth";
import { ApiError } from "../hosts/http";
import { advisoryStatus, fixedVersion, isNewer } from "./matching";
import type { AdvisoryFinding, ReleaseFinding } from "./extractors/common";
import type { Source } from "./sources";
import type { Package } from "./inventory";
const sourceColumns = `name, kind, url, etag, last_modified AS lastModified, last_checked_at AS lastCheckedAt,
  next_check_at AS nextCheckAt, last_status AS lastStatus, last_error AS lastError, consecutive_failures AS consecutiveFailures`;
const releaseColumns = `id, component, version, published_at AS publishedAt, url, is_newer AS isNewer, seen_at AS seenAt, notified_at AS notifiedAt`;
const advisoryColumns = `id, component, source, severity, cvss, summary, url, affected, fixed_version AS fixedVersion,
  published_at AS publishedAt, seen_at AS seenAt, status, ignored_until AS ignoredUntil, note`;
const releaseRow = ReleaseSchema.extend({ isNewer: z.union([z.literal(0), z.literal(1)]).transform(Boolean) });
const findingSchema = AdvisorySchema.omit({ status: true, ignoredUntil: true, note: true, seenAt: true, fixedVersion: true }).extend({
  package: z.string().max(512).optional(),
  ranges: z.array(z.strictObject({ introduced: z.string().optional(), fixed: z.string().optional(), lastAffected: z.string().optional(), limit: z.string().optional(), exact: z.string().optional() })).max(2000),
});
export function createIntelStore(db: DatabaseConnection, now: () => Date) {
  const source = (name: string) => IntelSourceSchema.array().parse(db.query(`SELECT ${sourceColumns} FROM intel_sources WHERE name = ?`, [name]))[0] ?? null;
  const advisory = (id: string) => AdvisorySchema.array().parse(db.query(`SELECT ${advisoryColumns} FROM advisories WHERE id = ?`, [id]))[0] ?? null;
  const cache = <T extends z.ZodType>(name: string, schema: T): z.output<T> | null => {
    const row = db.query<{ value: string }>("SELECT value FROM settings WHERE key = ?", [`intel.${name}`])[0];
    return row ? schema.parse(JSON.parse(row.value) as unknown) : null;
  };
  const setCache = (name: string, value: unknown) => {
    db.execute("INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
      [`intel.${name}`, JSON.stringify(value), now().toISOString()]);
  };
  return { source, advisory, cache, setCache, transaction: <T>(work: () => T) => transaction(db, work),
    syncSources(sources: Source[]) {
      transaction(db, () => {
        for (const item of sources) {
          const previous = source(item.name);
          if (previous && previous.url !== item.url) {
            db.execute("DELETE FROM settings WHERE key = ?", [`intel.source.${item.name}`]);
            db.execute("DELETE FROM intel_sources WHERE name = ?", [item.name]);
          }
          db.execute("INSERT INTO intel_sources(name, kind, url) VALUES (?, ?, ?) ON CONFLICT(name) DO NOTHING", [item.name, item.kind, item.url]);
        }
        for (const row of db.query<{ name: string }>("SELECT name FROM intel_sources")) if (!sources.some((item) => item.name === row.name)) {
          db.execute("DELETE FROM intel_sources WHERE name = ?", [row.name]);
          db.execute("DELETE FROM settings WHERE key = ?", [`intel.source.${row.name}`]);
        }
      });
    },
    sources: () => IntelSourceSchema.array().parse(db.query(`SELECT ${sourceColumns} FROM intel_sources ORDER BY name`)),
    saveSource(item: IntelSource) {
      const value = IntelSourceSchema.parse(item);
      db.execute(`UPDATE intel_sources SET etag=?, last_modified=?, last_checked_at=?, next_check_at=?, last_status=?, last_error=?, consecutive_failures=? WHERE name=?`,
        [value.etag, value.lastModified, value.lastCheckedAt, value.nextCheckAt, value.lastStatus, value.lastError, value.consecutiveFailures, value.name]);
    },
    releases(query: ReleaseQuery) {
      const clauses: string[] = [], values: (string | number)[] = [];
      if (query.component) { clauses.push("component = ?"); values.push(query.component); }
      if (query.newerOnly) clauses.push("is_newer = 1");
      const where = clauses.length ? ` WHERE ${clauses.join(" AND ")}` : "";
      const total = z.object({ total: z.number() }).parse(db.query(`SELECT COUNT(*) AS total FROM releases${where}`, values)[0]).total;
      const items = releaseRow.array().parse(db.query(`SELECT ${releaseColumns} FROM releases${where} ORDER BY seen_at DESC, id DESC LIMIT ? OFFSET ?`,
        [...values, query.perPage, (query.page - 1) * query.perPage]));
      return ReleasePageSchema.parse({ items, total, page: query.page, perPage: query.perPage });
    },
    allReleases: () => releaseRow.array().parse(db.query(`SELECT ${releaseColumns} FROM releases ORDER BY id`)),
    allAdvisories: () => AdvisorySchema.array().parse(db.query(`SELECT ${advisoryColumns} FROM advisories ORDER BY id`)),
    advisories(query: AdvisoryQuery) {
      const clauses: string[] = [], values: string[] = [];
      for (const [key, value] of [["component", query.component], ["severity", query.severity], ["status", query.status]]) if (value) { clauses.push(`${key} = ?`); values.push(value); }
      const where = clauses.length ? ` WHERE ${clauses.join(" AND ")}` : "";
      const total = z.object({ total: z.number() }).parse(db.query(`SELECT COUNT(*) AS total FROM advisories${where}`, values)[0]).total;
      const items = AdvisorySchema.array().parse(db.query(`SELECT ${advisoryColumns} FROM advisories${where} ORDER BY seen_at DESC, id LIMIT ? OFFSET ?`,
        [...values, query.perPage, (query.page - 1) * query.perPage]));
      return AdvisoryPageSchema.parse({ items, total, page: query.page, perPage: query.perPage });
    },
    upsertRelease(item: ReleaseFinding, shipped: string) {
      const old = releaseRow.array().parse(db.query(`SELECT ${releaseColumns} FROM releases WHERE component=? AND version=?`, [item.component, item.version]))[0];
      const value = ReleaseSchema.parse({ ...item, id: old?.id ?? 1, seenAt: old?.seenAt ?? now().toISOString(), notifiedAt: old?.notifiedAt ?? null, isNewer: isNewer(item.component, shipped, item.version) });
      db.execute(`INSERT INTO releases(component, version, published_at, url, is_newer, seen_at) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(component,version) DO UPDATE SET published_at=excluded.published_at, url=excluded.url, is_newer=excluded.is_newer`,
      [value.component, value.version, value.publishedAt, value.url, Number(value.isNewer), value.seenAt]);
      return { item: value, fresh: value.isNewer && (!old || !old.isNewer) };
    },
    upsertAdvisory(finding: AdvisoryFinding, shipped: string, alternatives: { finding: AdvisoryFinding; version: string }[] = [{ finding, version: shipped }]) {
      const parsed = findingSchema.parse(finding);
      const old = advisory(finding.id);
      const status = advisoryStatus(finding.component, shipped, finding.ranges, old ?? undefined, now());
      if (!status) return null;
      if (old && ["nginx_advisories", "openssl_secjson"].includes(old.source) && finding.source === "nvd") return null;
      const fields = { id: parsed.id, component: parsed.component, source: parsed.source, severity: parsed.severity, cvss: parsed.cvss,
        summary: parsed.summary, url: parsed.url, affected: parsed.affected, publishedAt: parsed.publishedAt };
      const item = AdvisorySchema.parse({ ...fields, fixedVersion: fixedVersion(finding.component, shipped, parsed.ranges),
        seenAt: old?.seenAt ?? now().toISOString(), status, ignoredUntil: status === "ignored" ? old?.ignoredUntil ?? null : null, note: old?.note ?? "" });
      db.execute(`INSERT INTO advisories(id,component,source,severity,cvss,summary,url,affected,fixed_version,published_at,seen_at,status,ignored_until,note)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET component=excluded.component,source=excluded.source,severity=excluded.severity,
        cvss=excluded.cvss,summary=excluded.summary,url=excluded.url,affected=excluded.affected,fixed_version=excluded.fixed_version,
        published_at=excluded.published_at,status=excluded.status,ignored_until=excluded.ignored_until`,
      [item.id, item.component, item.source, item.severity, item.cvss, item.summary, item.url, item.affected, item.fixedVersion, item.publishedAt, item.seenAt, item.status, item.ignoredUntil, item.note]);
      setCache(`advisory.${item.id}`, alternatives.map((match) => ({ finding: findingSchema.parse(match.finding), shipped: match.version })));
      return { item, fresh: status === "open" && (!old || ["fixed_in_image", "not_affected"].includes(old.status) || old.severity !== item.severity) };
    },
    refreshReleases(versions: Map<string, string>) {
      for (const item of releaseRow.array().parse(db.query(`SELECT ${releaseColumns} FROM releases`))) {
        const shipped = versions.get(item.component);
        if (shipped !== undefined) db.execute("UPDATE releases SET is_newer=? WHERE id=?", [Number(isNewer(item.component, shipped, item.version)), item.id]);
      }
    },
    refreshAdvisories(versions: Map<string, string>, packages: Package[] = []) {
      for (const item of AdvisorySchema.array().parse(db.query(`SELECT ${advisoryColumns} FROM advisories`))) {
        const saved = cache(`advisory.${item.id}`, z.array(z.object({ finding: findingSchema, shipped: z.string() })).min(1).max(2000));
        if (!saved) continue;
        const matches = saved.flatMap((match) => {
          const candidates = match.finding.source === "osv" ? packages.filter((pkg) => pkg.purl === match.finding.package &&
            (match.finding.component.startsWith("npm.") ? pkg.component.startsWith("npm.") : pkg.component === match.finding.component))
            .map((pkg) => ({ component: pkg.component, version: pkg.version })) :
            [{ component: match.finding.component, version: versions.get(match.finding.component) ?? match.shipped }];
          if (!candidates.length && match.finding.source === "osv" && packages.length) return [{ finding: match.finding, shipped: match.shipped, status: "not_affected" as const, absent: true }];
          return (candidates.length ? candidates : [{ component: match.finding.component, version: match.shipped }]).map(({ component, version }) => ({
            finding: { ...match.finding, component }, shipped: version, status: advisoryStatus(component, version, match.finding.ranges, undefined, now()), absent: false }));
        });
        const matched = matches.find((match) => match.status === "open") ?? matches.find((match) => match.status === "fixed_in_image") ?? matches.find((match) => match.status === "not_affected");
        if (!matched) continue;
        const current = advisoryStatus(matched.finding.component, matched.shipped, matched.finding.ranges, item, now());
        const status = matched.absent ? (current === "ignored" ? "ignored" : "not_affected") : current;
        if (status && (status !== item.status || item.component !== matched.finding.component)) db.execute("UPDATE advisories SET status=?, ignored_until=?, fixed_version=?, component=? WHERE id=?",
          [status, status === "ignored" ? item.ignoredUntil : null, fixedVersion(matched.finding.component, matched.shipped, matched.finding.ranges), matched.finding.component, item.id]);
      }
    },
    updateAdvisory(id: string, patch: AdvisoryUpdate): Advisory {
      const previous = advisory(id); if (!previous) throw new ApiError(404, "not_found", "Advisory not found");
      const item = AdvisorySchema.parse({ ...previous, ...patch, ...(patch.status === "open" ? { ignoredUntil: null } : {}) });
      if (item.ignoredUntil && item.status !== "ignored") throw new ApiError(422, "validation", "Ignore expiry requires ignored status");
      db.execute("UPDATE advisories SET status=?, ignored_until=?, note=? WHERE id=?", [item.status, item.ignoredUntil, item.note, item.id]);
      return item;
    },
  };
}
export type IntelStore = ReturnType<typeof createIntelStore>;
