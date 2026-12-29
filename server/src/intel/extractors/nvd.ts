import { z } from "@npc/shared";
import { severity } from "../matching";
import type { VersionRange } from "../matching";
import { date, id, json, plain, rangesText } from "./common";
import type { Context, Extraction } from "./common";
const Match = z.object({ vulnerable: z.boolean(), criteria: z.string(), versionStartIncluding: z.string().optional(), versionStartExcluding: z.string().optional(),
  versionEndIncluding: z.string().optional(), versionEndExcluding: z.string().optional() });
const Node = z.object({ operator: z.enum(["AND", "OR"]), negate: z.boolean().optional(), cpeMatch: z.array(Match) });
const Metric = z.object({ type: z.string().optional(), cvssData: z.object({ baseScore: z.number().min(0).max(10) }) });
const Response = z.object({ startIndex: z.number().int().nonnegative(), resultsPerPage: z.number().int().nonnegative(), totalResults: z.number().int().nonnegative(),
  vulnerabilities: z.array(z.object({ cve: z.object({ id: z.string(), published: z.string(), vulnStatus: z.string().optional(),
    descriptions: z.array(z.object({ lang: z.string(), value: z.string() })),
    metrics: z.object({ cvssMetricV40: z.array(Metric).optional(), cvssMetricV31: z.array(Metric).optional(), cvssMetricV30: z.array(Metric).optional(), cvssMetricV2: z.array(Metric).optional() }).optional(),
    configurations: z.array(z.object({ operator: z.enum(["AND", "OR"]).optional(), negate: z.boolean().optional(), nodes: z.array(Node) })).optional() }) })).max(2000) });
export function extract(bytes: Uint8Array, context: Context & { cpe: string }): Extraction & { nextIndex: number | null } {
  const response = json(bytes, Response);
  if (!response.vulnerabilities.length && response.startIndex < response.totalResults) throw new Error("Empty NVD page before end");
  const advisories = response.vulnerabilities.flatMap(({ cve }) => {
    if (cve.vulnStatus === "Rejected") return [];
    const ranges = (cve.configurations ?? []).filter((config) => !config.negate).flatMap((config) => config.nodes.filter((node) => !node.negate).flatMap((node) => node.cpeMatch))
      .filter((match) => match.vulnerable && match.criteria.startsWith(context.cpe + ":")).flatMap((match): VersionRange[] => {
        const version = match.criteria.split(":")[5];
        if (!version) throw new Error("Malformed NVD CPE");
        if (version !== "*" && version !== "-") return [{ exact: version }];
        if (match.versionStartExcluding) return [{ exact: context.version }];
        return [{ introduced: match.versionStartIncluding ?? "0", ...(match.versionEndExcluding ? { fixed: match.versionEndExcluding } : {}),
          ...(match.versionEndIncluding ? { lastAffected: match.versionEndIncluding } : {}) }];
      });
    if (!ranges.length) return [];
    const metrics = cve.metrics;
    const scores = (metrics?.cvssMetricV40 ?? metrics?.cvssMetricV31 ?? metrics?.cvssMetricV30 ?? metrics?.cvssMetricV2 ?? []).map((entry) => entry.cvssData.baseScore);
    const cvss = scores.length ? Math.max(...scores) : null;
    return [{ id: id(cve.id), component: context.component, source: "nvd" as const, cvss, severity: severity(cvss),
      summary: plain(cve.descriptions.find((entry) => entry.lang === "en")?.value ?? cve.id), url: `https://nvd.nist.gov/vuln/detail/${id(cve.id)}`,
      publishedAt: date(cve.published), ranges, affected: rangesText(ranges) }];
  });
  const next = response.startIndex + response.vulnerabilities.length;
  return { advisories, nextIndex: next < response.totalResults ? next : null };
}
