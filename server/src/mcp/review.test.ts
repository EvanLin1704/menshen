import { expect, test } from "bun:test";
import type { Language, WafExclusion } from "@npc/shared";
import { reviewConfiguration } from "./review";
import type { ReviewCertificate, ReviewFacts, ReviewHost, ReviewSystem } from "./review";
import { FindingCodeSchema, FindingSchema } from "./schemas";

const now = Date.parse("2026-12-25T10:00:00.000Z");
const inDays = (days: number) => new Date(now + days * 86400000).toISOString();
const host = (extra: Partial<ReviewHost> = {}): ReviewHost => ({ kind: "proxy", id: 1, name: "shop.example", enabled: true, certificateId: 1, sslForced: true, hstsEnabled: true, wafMode: "block",
  disabledCategories: [], exclusions: [], upstreamErrors: 0, accessListId: 1, ...extra });
const certificate = (extra: Partial<ReviewCertificate> = {}): ReviewCertificate => ({ id: 1, name: "shop", status: "issued", notAfter: inDays(60), ...extra });
const system = (extra: Partial<ReviewSystem> = {}): ReviewSystem => ({ accessLists: [{ id: 1, name: "office" }], usedAccessLists: new Set([1]), channelsEnabled: 1, adminHostEnabled: true, advisories: [],
  accessLogEnabled: true, hubAutoUpdate: true, tuningApplied: true, ...extra });
const review = (extra: Partial<ReviewFacts> = {}, lang: Language = "en") => reviewConfiguration({ hosts: [host()], certificates: [certificate()], system: system(), now, ...extra }, lang).map((item) => FindingSchema.parse(item));
const codes = (extra: Partial<ReviewFacts>) => review(extra).map((item) => `${item.code}:${item.severity}`);
const exclusion = (value: Record<string, unknown>) => ({ id: 1, proxyHostId: 1, note: "", createdAt: inDays(-1), ...value } as unknown as WafExclusion);

test("a clean configuration has no findings", () => {
  expect(review()).toEqual([]);
  expect(review({ hosts: [host(), host({ kind: "redirection", id: 2, wafMode: "off" }), host({ kind: "dead", id: 3, certificateId: null, sslForced: false, hstsEnabled: false, wafMode: "off" }), host({ kind: "stream", id: 4, certificateId: null, sslForced: false, hstsEnabled: false, wafMode: null })] })).toEqual([]);
  expect(review({ hosts: [host({ upstreamErrors: 4, exclusions: [exclusion({ kind: "path", value: "/api/" }), exclusion({ kind: "rule_id", value: "942100" }), exclusion({ kind: "target", ruleId: "942100", target: "ARGS:q" })] })], certificates: [certificate({ notAfter: inDays(14) })] })).toEqual([]);
});

test("each host finding appears for its own cause only", () => {
  const cases: [Partial<ReviewHost>, string[]][] = [
    [{ certificateId: null, sslForced: false, hstsEnabled: false }, ["certificate_missing:high"]], [{ sslForced: false, hstsEnabled: false }, ["https_redirect_missing:medium"]], [{ hstsEnabled: false }, ["hsts_off:low"]],
    [{ wafMode: "off" }, ["waf_off:high"]], [{ wafMode: "detect" }, ["waf_detect_only:medium"]], [{ upstreamErrors: 5 }, ["upstream_errors:high"]],
    [{ exclusions: [exclusion({ kind: "path", value: "/" })] }, ["wide_exclusion:high"]], [{ exclusions: [exclusion({ kind: "target", ruleId: null, target: "ARGS:q" })] }, ["wide_exclusion:low"]],
    [{ disabledCategories: ["sqli", "xss"] }, ["wide_exclusion:medium"]], [{ enabled: false, wafMode: "off", certificateId: null }, ["host_disabled:low"]],
    [{ wafMode: "off", disabledCategories: ["sqli"] }, ["waf_off:high"]], [{ kind: "redirection", certificateId: null, wafMode: "off" }, ["certificate_missing:low"]],
  ];
  for (const [extra, expected] of cases) expect(codes({ hosts: [host(extra)] })).toEqual(expected);
});

test("certificates and system findings", () => {
  expect(codes({ certificates: [certificate({ notAfter: inDays(13.9) })] })).toEqual(["certificate_expiring:medium"]);
  expect(codes({ certificates: [certificate({ notAfter: inDays(2) })] })).toEqual(["certificate_expiring:high"]);
  expect(codes({ certificates: [certificate({ status: "failed", notAfter: inDays(-1) })] })).toEqual(["certificate_expiring:critical", "certificate_failed:high"]);
  expect(codes({ certificates: [certificate({ status: "failed", notAfter: null })] })).toEqual(["certificate_failed:high"]);
  const cases: [Partial<ReviewSystem>, string][] = [[{ usedAccessLists: new Set() }, "access_list_unused:low"], [{ channelsEnabled: 0 }, "notification_channel_missing:medium"], [{ adminHostEnabled: false }, "admin_without_https:medium"],
    [{ accessLogEnabled: false }, "access_log_off:medium"], [{ hubAutoUpdate: false }, "rule_updates_off:medium"], [{ tuningApplied: false }, "waf_tuning_not_applied:high"],
    [{ advisories: [{ component: "openssl", severity: "low" }, { component: "nginx", severity: "high" }] }, "advisories_open:high"]];
  for (const [extra, expected] of cases) expect(codes({ system: system(extra) })).toEqual([expected]);
  expect(codes({ system: null })).toEqual([]);
});

test("findings are sorted by severity, cover every code, and read in every language", () => {
  const worst: Partial<ReviewFacts> = { hosts: [host({ hstsEnabled: false, wafMode: "detect", upstreamErrors: 9, disabledCategories: ["rce"] }), host({ id: 2, certificateId: null, wafMode: "off" }), host({ id: 3, sslForced: false }), host({ id: 4, enabled: false })],
    certificates: [certificate({ status: "failed", notAfter: inDays(-1) })], system: system({ usedAccessLists: new Set(), channelsEnabled: 0, adminHostEnabled: false, accessLogEnabled: false, hubAutoUpdate: false, tuningApplied: false,
      advisories: [{ component: "nginx", severity: "medium" }] }) };
  const english = review(worst), chinese = review(worst, "zh-TW"), japanese = review(worst, "ja"), ranks = ["critical", "high", "medium", "low"];
  expect(english.map((item) => ranks.indexOf(item.severity))).toEqual(english.map((item) => ranks.indexOf(item.severity)).sort());
  expect([...new Set(english.map((item) => item.code))].sort()).toEqual([...FindingCodeSchema.options].sort());
  expect(chinese.map((item) => item.code)).toEqual(english.map((item) => item.code));
  expect(japanese.map((item) => item.code)).toEqual(english.map((item) => item.code));
  for (const item of english) expect(`${item.message}${item.suggestion}`).not.toMatch(/[\u3040-\u30ff\u4e00-\u9fff]|undefined/);
  for (const item of chinese) expect(item.message).toMatch(/[\u4e00-\u9fff]/);
  for (const item of chinese) expect(`${item.message}${item.suggestion}`).not.toMatch(/[\u3040-\u30ff]/);
  for (const item of japanese) for (const text of [item.message, item.suggestion]) { expect(text).toMatch(/[\u3040-\u309f]/); expect(text).toEndWith("。"); expect(text).not.toContain("undefined"); }
});
