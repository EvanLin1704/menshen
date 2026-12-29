import { z } from "@npc/shared";
import type { Severity } from "@npc/shared";
import { severity } from "../matching";
import { date, id, json, plain, rangesText, text } from "./common";
import type { Context, Extraction } from "./common";
const Version = z.object({ version: z.string().min(1), status: z.enum(["affected", "unaffected", "unknown"]),
  lessThan: z.string().optional(), lessThanOrEqual: z.string().optional(), changes: z.array(z.unknown()).max(0).optional() });
const Metric = z.object({ baseScore: z.number().min(0).max(10) });
const Rating = z.object({ content: z.object({ text: z.string() }) });
const Record = z.object({ cveMetadata: z.object({ cveId: z.string(), state: z.string(), datePublished: z.string().optional() }),
  containers: z.object({ cna: z.object({ title: z.string().optional(), datePublic: z.string().optional(),
    descriptions: z.array(z.object({ lang: z.string(), value: z.string() })).min(1),
    affected: z.array(z.object({ product: z.string(), versions: z.array(Version).min(1) })).min(1),
    metrics: z.array(z.object({ cvssV3_1: Metric.optional(), cvssV3_0: Metric.optional(), cvssV4_0: Metric.optional(),
      other: Rating.optional().catch(undefined) })).optional() }) }) });
const products = new Set(["openssl", "openssl library"]);
const ratings = new Map<string, Severity>([["critical", "critical"], ["high", "high"], ["moderate", "medium"], ["low", "low"]]);
function newestFirst(left: string, right: string): number {
  const [leftYear = 0, leftNumber = 0] = left.slice(4, -5).split("-").map(Number), [rightYear = 0, rightNumber = 0] = right.slice(4, -5).split("-").map(Number);
  return rightYear - leftYear || rightNumber - leftNumber;
}
export function index(bytes: Uint8Array): string[] {
  const html = z.string().max(1048576).parse(text(bytes));
  const ids = [...html.matchAll(/href=["'](?:\/news\/secjson\/)?(cve-\d{4}-\d{4,7}\.json)["']/gi)].map((match) => match[1]?.toLowerCase() ?? "");
  if (!ids.length) throw new Error("No OpenSSL CVE links parsed");
  return [...new Set(ids)].sort(newestFirst);
}
export function extract(bytes: Uint8Array, context: Context): Extraction {
  const record = json(bytes, Record), cna = record.containers.cna;
  if (record.cveMetadata.state !== "PUBLISHED") throw new Error("Unpublished OpenSSL CVE");
  const ranges = cna.affected.filter((item) => products.has(item.product.toLowerCase())).flatMap((item) => item.versions.filter((entry) => entry.status === "affected").map((entry) => {
    if (entry.lessThan === "*" || entry.lessThanOrEqual === "*") throw new Error("Unsupported OpenSSL wildcard range");
    return entry.lessThan ? { introduced: entry.version, fixed: entry.lessThan } : entry.lessThanOrEqual ? { introduced: entry.version, lastAffected: entry.lessThanOrEqual } : { exact: entry.version };
  }));
  if (!ranges.length) throw new Error("No OpenSSL affected ranges parsed");
  const scores = (cna.metrics ?? []).flatMap((metric) => [metric.cvssV4_0?.baseScore, metric.cvssV3_1?.baseScore, metric.cvssV3_0?.baseScore]).filter((score) => score !== undefined);
  const cvss = scores.length ? Math.max(...scores) : null;
  const rated = (cna.metrics ?? []).map((metric) => ratings.get(metric.other?.content.text.trim().toLowerCase() ?? "")).find((rating) => rating !== undefined);
  return { advisories: [{ id: id(record.cveMetadata.cveId), component: context.component, source: "openssl_secjson", cvss, severity: rated ?? severity(cvss),
    summary: plain(cna.title ?? cna.descriptions.find((entry) => entry.lang === "en")?.value ?? "OpenSSL advisory"), url: context.url,
    publishedAt: date(cna.datePublic ?? record.cveMetadata.datePublished), ranges, affected: rangesText(ranges) }] };
}
