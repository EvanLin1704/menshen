/* eslint-disable security/detect-unsafe-regex -- Version input is capped at 64 ASCII characters before the bounded component grammars run. */
import type { Advisory, AdvisoryStatus, Severity } from "@npc/shared";
import { alpinePackage } from "./alpine";
import { apkPrerelease, compareApkVersions } from "./apk-version";

export interface VersionRange { introduced?: string | undefined; fixed?: string | undefined; lastAffected?: string | undefined; limit?: string | undefined; exact?: string | undefined }
interface Version { numbers: number[]; pre: string[]; suffix: string }
export function canonicalComponent(component: string): string {
  if (/^bun(?:-musl(?:-arm64)?|-runtime)?$/.test(component)) return "bun";
  if (/^(lego|tini)-(amd64|arm64)$/.test(component)) return component.split("-")[0] ?? component;
  if (/^(musl|libgcc|libstdcxx|ca-certificates|tzdata)-arm64$/.test(component)) return component.replace(/-arm64$/, "");
  return component === "openssl-cli" ? "openssl" : component;
}
function version(component: string, value: string): Version | null {
  if (value.length > 64 || /\s/.test(value)) return null;
  const kind = canonicalComponent(component);
  let text = value;
  if (kind === "nginx") text = text.replace(/^release-/, "");
  if (kind === "openssl") text = text.replace(/^openssl-/, "");
  if (kind === "pcre2") text = text.replace(/^pcre2-/, "");
  if (kind === "bun") text = text.replace(/^bun-/, "");
  if (kind === "go") text = text.replace(/^go/, "");
  text = text.replace(/^v/, "");
  if (kind === "luajit") {
    const dated = /^(\d+)\.(\d+)-(\d{8})$/.exec(text);
    if (dated) return { numbers: dated.slice(1).map(Number), pre: [], suffix: "" };
  }
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?([a-z]{1,2})?(?:(?:-)?(rc\d+|beta\d+|alpha\d+)|-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(text);
  if (!match || (match[5] && kind !== "openssl")) return null;
  const numbers = match.slice(1, 5).map((item) => Number(item ?? 0));
  if (numbers.some((item) => !Number.isSafeInteger(item))) return null;
  const pre = (match[6]?.replace(/^(rc|beta|alpha)(\d+)$/, "$1.$2") ?? match[7] ?? "").split(".").filter(Boolean);
  return { numbers, pre, suffix: match[5] ?? "" };
}
export function compareVersions(component: string, left: string, right: string): number | null {
  if (alpinePackage(component)) return compareApkVersions(left, right);
  if (["geoip", "cloudflare"].includes(component)) {
    const pattern = component === "geoip" ? /^\d{4}-\d{2}$/ : /^\d{4}-\d{2}-\d{2}(?:T[0-9:.]+Z)?(?:-[a-f0-9]{12})?$/;
    if (!pattern.test(left) || !pattern.test(right)) return null;
    const a = Date.parse(component === "geoip" ? left + "-01" : left.replace(/-[a-f0-9]{12}$/, "")), b = Date.parse(component === "geoip" ? right + "-01" : right.replace(/-[a-f0-9]{12}$/, ""));
    return Number.isFinite(a) && Number.isFinite(b) ? Math.sign(a - b) : null;
  }
  const a = version(component, left), b = version(component, right);
  if (!a || !b) return null;
  for (let i = 0; i < Math.max(a.numbers.length, b.numbers.length); i++) {
    const delta = (a.numbers.at(i) ?? 0) - (b.numbers.at(i) ?? 0);
    if (delta) return Math.sign(delta);
  }
  if (a.suffix !== b.suffix) return a.suffix.length !== b.suffix.length ? Math.sign(a.suffix.length - b.suffix.length) : a.suffix < b.suffix ? -1 : 1;
  if (!a.pre.length || !b.pre.length) return a.pre.length ? -1 : b.pre.length ? 1 : 0;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre.at(i), y = b.pre.at(i);
    if (x === y) continue;
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) return Math.sign(Number(x) - Number(y));
    if (nx !== ny) return nx ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}
export function acceptsPrerelease(component: string, shipped: string, candidate: string, prerelease = false): boolean {
  if (alpinePackage(component)) return !(prerelease || apkPrerelease(candidate)) || apkPrerelease(shipped);
  return !(prerelease || version(component, candidate)?.pre.length) || Boolean(version(component, shipped)?.pre.length);
}
export function isNewer(component: string, shipped: string, candidate: string): boolean {
  if (["geoip", "cloudflare"].includes(component) && shipped === "unknown") return compareVersions(component, candidate, candidate) === 0;
  if (!acceptsPrerelease(component, shipped, candidate)) return false;
  if (canonicalComponent(component) === "nginx") {
    const current = version(component, shipped), next = version(component, candidate);
    if (current && next && (current.numbers[1] ?? 0) % 2 === 0 && (next.numbers[1] ?? 0) % 2 === 1) return false;
  }
  if (canonicalComponent(component) === "openssl" && /^(?:openssl-)?v?\d+\.\d+\.\d+$/.test(shipped)) {
    const current = version(component, shipped), next = version(component, candidate);
    if (current && next && (current.numbers[0] !== next.numbers[0] || current.numbers[1] !== next.numbers[1])) return false;
  }
  return compareVersions(component, candidate, shipped) === 1;
}
export function inRange(component: string, shipped: string, range: VersionRange): boolean {
  if (range.exact) return compareVersions(component, shipped, range.exact) === 0 || shipped === range.exact;
  const compare = (bound: string) => compareVersions(component, shipped, bound);
  if (range.introduced && range.introduced !== "0") { const n = compare(range.introduced); if (n === null || n < 0) return false; }
  for (const end of [range.fixed, range.limit]) if (end) { const n = compare(end); if (n === null || n >= 0) return false; }
  if (range.lastAffected) { const n = compare(range.lastAffected); if (n === null || n > 0) return false; }
  return Boolean(range.introduced || range.fixed || range.lastAffected || range.limit);
}
export function advisoryStatus(component: string, shipped: string, ranges: VersionRange[], previous?: Pick<Advisory, "status" | "ignoredUntil">,
  now = new Date()): AdvisoryStatus | null {
  if (previous?.status === "ignored" && (!previous.ignoredUntil || Date.parse(previous.ignoredUntil) > now.getTime())) return "ignored";
  if (compareVersions(component, shipped, shipped) === null || ranges.some((range) => [
    range.introduced === "0" ? undefined : range.introduced, range.fixed, range.lastAffected, range.limit, range.exact,
  ].some((bound) => bound !== undefined && compareVersions(component, shipped, bound) === null))) return null;
  if (ranges.some((range) => inRange(component, shipped, range))) return "open";
  if (ranges.some((range) => range.fixed && (compareVersions(component, shipped, range.fixed) ?? -1) >= 0)) return "fixed_in_image";
  return "not_affected";
}
export function fixedVersion(component: string, shipped: string, ranges: VersionRange[]): string | null {
  const relevant = ranges.find((range) => inRange(component, shipped, range));
  if (relevant) return relevant.fixed ?? null;
  const fixes = ranges.flatMap((range) => range.fixed ? [range.fixed] : []).filter((fix) => (compareVersions(component, shipped, fix) ?? -1) >= 0);
  return fixes.sort((a, b) => compareVersions(component, b, a) ?? 0)[0] ?? null;
}
export const severity = (score: number | null): Severity => score === null ? "medium" : score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
