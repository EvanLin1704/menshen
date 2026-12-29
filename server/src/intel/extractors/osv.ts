import { AdvisoryIdSchema, z } from "@npc/shared";
import { severity } from "../matching";
import type { VersionRange } from "../matching";
import { cvssScore } from "./cvss";
import { date, id, json, plain, rangesText } from "./common";
import type { Context, Extraction } from "./common";
import type { Package } from "../inventory";
const OsvId = z.union([AdvisoryIdSchema, z.string().regex(/^ALPINE-CVE-\d{4}-\d{4,7}$/)]);
export const advisoryId = (value: string) => id(OsvId.parse(value).replace(/^ALPINE-(?=CVE-)/, ""));
const Event = z.union([z.object({ introduced: z.string() }), z.object({ fixed: z.string() }), z.object({ last_affected: z.string() }), z.object({ limit: z.string() })]);
const Record = z.object({ id: OsvId, modified: z.string(), published: z.string().optional(), withdrawn: z.string().optional(),
  summary: z.string().optional(), details: z.string().optional(), severity: z.array(z.object({ type: z.string(), score: z.string() })).optional(),
  affected: z.array(z.object({ package: z.object({ name: z.string(), ecosystem: z.string(), purl: z.string().optional() }),
    versions: z.array(z.string()).optional(), ranges: z.array(z.object({ type: z.enum(["SEMVER", "ECOSYSTEM", "GIT"]), events: z.array(Event).min(1) })).optional(),
    severity: z.array(z.object({ type: z.string(), score: z.string() })).optional() })).min(1) });
export function batch(bytes: Uint8Array, expected: number): string[][] {
  const result = json(bytes, z.object({ results: z.array(z.object({ vulns: z.array(z.object({ id: OsvId, modified: z.string() })).max(1000).optional(),
    next_page_token: z.string().optional() })).length(expected) }));
  if (result.results.some((row) => row.next_page_token)) throw new Error("OSV batch pagination requires a smaller query");
  return result.results.map((row) => (row.vulns ?? []).map((vuln) => vuln.id));
}
export function extract(bytes: Uint8Array, context: Context & { purl: string; packageName: string; ecosystem: Package["ecosystem"] }): Extraction {
  const record = json(bytes, Record);
  if (record.withdrawn) return { advisories: [] };
  const affected = record.affected.filter((item) => item.package.ecosystem === context.ecosystem &&
    (item.package.name === context.packageName || !context.ecosystem.startsWith("Alpine:") && item.package.purl === context.purl));
  if (!affected.length) throw new Error("OSV package mismatch");
  const ranges: VersionRange[] = [];
  for (const entry of affected) {
    for (const value of entry.versions ?? []) ranges.push({ exact: value });
    for (const range of entry.ranges ?? []) {
      if (range.type === "GIT") continue;
      let start: string | undefined;
      for (const event of range.events) {
        if ("introduced" in event) { if (start !== undefined) throw new Error("Unclosed OSV range"); start = event.introduced; }
        else {
          if (start === undefined) throw new Error("OSV range has no introduction");
          ranges.push({ introduced: start, ...("fixed" in event ? { fixed: event.fixed } : "last_affected" in event ? { lastAffected: event.last_affected } : { limit: event.limit }) }); start = undefined;
        }
      }
      if (start !== undefined) ranges.push({ introduced: start });
    }
  }
  if (!ranges.length) throw new Error("OSV has no supported version ranges");
  const scores = [...record.severity ?? [], ...affected.flatMap((entry) => entry.severity ?? [])].map((entry) => cvssScore(entry.score)).filter((score) => score !== null);
  const cvss = scores.length ? Math.max(...scores) : null;
  return { advisories: [{ id: advisoryId(record.id), component: context.component, source: "osv", package: context.purl, cvss, severity: severity(cvss),
    summary: plain(record.summary ?? record.details ?? record.id), url: `https://osv.dev/vulnerability/${encodeURIComponent(record.id)}`,
    publishedAt: date(record.published), ranges, affected: rangesText(ranges) }] };
}
