import { z } from "@npc/shared";
import { compareVersions } from "../matching";
import type { VersionRange } from "../matching";
import { id, plain, rangesText, text } from "./common";
import type { AdvisoryFinding, Context, Extraction } from "./common";
const Version = z.string().regex(/^\d+\.\d+\.\d+$/);
export function extract(bytes: Uint8Array, context: Context): Extraction {
  const html = z.string().max(1048576).parse(text(bytes));
  if (!/nginx security advisories/i.test(html)) throw new Error("Missing nginx advisory page marker");
  const advisories: AdvisoryFinding[] = [];
  for (const match of html.matchAll(/<li\b[^>]*>([\s\S]*?)<\/li>/gi)) {
    const body = match[1] ?? "";
    if (!/CVE-\d{4}-\d{4,7}/.test(body)) continue;
    const lines = body.replace(/<br\s*\/?\s*>/gi, "\n").split("\n").map((line) => plain(line, 2000));
    const affected = lines.find((line) => /^Vulnerable:/i.test(line))?.slice("Vulnerable:".length).trim();
    const fixed = lines.find((line) => /^Not vulnerable:/i.test(line))?.slice("Not vulnerable:".length).trim();
    if (!affected || !fixed) throw new Error("Malformed nginx advisory entry");
    const word = lines.find((line) => /^Severity:/i.test(line))?.slice("Severity:".length).trim().toLowerCase();
    const severity = word === "major" ? "high" : word === "low" || word === "none" ? "low" : "medium";
    if (affected.startsWith("nginx/Windows ")) continue;
    const fixes = fixed === "none" ? [] : fixed.split(",").map((item) => Version.parse(item.trim().replace(/\+$/, "")));
    const shipped = context.version.replace(/^release-/, "");
    const branch = shipped.split(".").slice(0, 2).join(".") + ".";
    const chosen = fixes.find((fix) => fix.startsWith(branch)) ?? fixes.sort((a, b) => compareVersions("nginx", b, a) ?? 0)[0];
    const ranges: VersionRange[] = affected === "all" ? [{ introduced: "0" }] : affected.split(",").map((part) => {
      const bounds = part.trim().split("-");
      const start = Version.parse(bounds[0]); const end = Version.parse(bounds[1] ?? bounds[0]);
      if (bounds.length > 2) throw new Error("Malformed nginx version range");
      return { introduced: start, lastAffected: end, ...(chosen ? { fixed: chosen } : {}) };
    });
    for (const cve of new Set(body.match(/CVE-\d{4}-\d{4,7}/g))) advisories.push({
      id: id(cve), component: context.component, source: "nginx_advisories", summary: plain(lines[0] ?? "nginx advisory"),
      severity, cvss: null, url: context.url, publishedAt: null, ranges, affected: rangesText(ranges),
    });
  }
  if (!advisories.length) throw new Error("No nginx advisory records parsed");
  return { advisories };
}
