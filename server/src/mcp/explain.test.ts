import { expect, test } from "bun:test";
import { languages } from "@npc/shared";
import type { Decision, HttpAccessEntry, Language, WafExclusion } from "@npc/shared";
import type { AlertEvidence } from "../security/alerts";
import { anonymise, addressMatcher, explainBlock, explainMissingHost, isBookkeepingRule } from "./explain";
import type { CrsIndex, ExplainFacts, ExplainHost } from "./explain";
import { BlockGroupSchema, GROUP_LIMIT } from "./schemas";

const at = (seconds: number) => new Date(Date.parse("2026-12-25T10:00:00.000Z") + seconds * 1000).toISOString();
const crs: CrsIndex = new Map([["942100", { category: "sqli", paranoia: 1 }], ["942130", { category: "sqli", paranoia: 2 }], ["941100", { category: "xss", paranoia: 1 }],
  ["911100", { category: "method", paranoia: 1 }], ["920420", { category: "protocol", paranoia: 1 }]]);
const host = (extra: Partial<ExplainHost> = {}): ExplainHost => ({ kind: "proxy", id: 1, name: "shop.example", rateLimit: "off", country: null, accessList: null, forwardAuth: false, clientCa: false,
  adminAllowList: false, hasAdvancedConfig: false, threshold: null, exclusions: [], ...extra });
const request = (extra: Partial<HttpAccessEntry> = {}): HttpAccessEntry => ({ time: at(0), clientIp: "203.0.113.27", country: "TW", hostKind: "proxy", hostId: 1, host: "shop.example", method: "POST",
  uri: "/checkout?q=1", protocol: "HTTP/2.0", status: 403, bytesSent: 10, requestTimeMs: 3, upstreamStatus: null, userAgent: "Browser", referer: "", tls: "TLSv1.3", stopped: true, ...extra });
const native = (id: string, targets: string[] = ["ARGS:q"], elsewhere = false) => ({ name: `native_rule:${id}`, targets, elsewhere });
const alert = (extra: Partial<AlertEvidence> = {}): AlertEvidence => ({ id: 7, at: at(0), sourceIp: "203.0.113.27", sourceCountry: "TW", host: { kind: "proxy", id: 1 }, method: "POST", uri: "/checkout?q=1",
  blocked: true, score: 5, rules: [native("942100"), native("949110", []), native("901340", []), native("980170", [])], ...extra });
const decision = (extra: Partial<Decision> = {}): Decision => ({ id: 1, value: "203.0.113.27", type: "ban", origin: "crowdsec", reason: "crowdsecurity/http-probing", createdAt: at(-600), expiresAt: at(3600), ...extra });
const facts = (extra: Partial<ExplainFacts> = {}): ExplainFacts => ({ host: host(), requests: [request()], ip: null, from: at(-3600), log: { enabled: true, oldestAt: at(-7200), truncated: false },
  alerts: { items: [], truncated: false }, decisions: [], crs, settings: { anonymised: false, community: false, failClosed: false }, ...extra });
const explain = (extra: Partial<ExplainFacts> = {}, lang: Language = "en") => {
  const result = explainBlock(facts(extra), lang);
  return { ...result, groups: result.groups.map((group) => BlockGroupSchema.parse(group)) };
};
const only = (extra: Partial<ExplainFacts> = {}, lang: Language = "en") => { const { groups } = explain(extra, lang); expect(groups).toHaveLength(1); return groups[0]!; };
const answered = (status: number, upstreamStatus: string | null, extra: Partial<ExplainFacts> = {}) => only({ requests: [request({ status, upstreamStatus, stopped: false })], ...extra });

test("one CRS rule on one parameter: exclude that parameter for that rule first, then the rule, then the threshold", () => {
  const group = only({ alerts: { items: [alert()], truncated: false } });
  expect(group).toMatchObject({ verdict: "waf_rule", count: 1, target: "ARGS:q", rules: [{ id: "942100", type: "crs", category: "sqli", paranoiaLevel: 1, targets: ["ARGS:q"] }] });
  expect(group.remedies).toEqual([
    { action: "exclude_target", ruleId: "942100", target: "ARGS:q", inPlace: false, where: "Proxy hosts → shop.example → WAF exclusions" },
    { action: "exclude_rule", ruleId: "942100", ruleName: null, inPlace: false, where: "Proxy hosts → shop.example → WAF exclusions" },
    { action: "raise_threshold", from: 5, to: 6, where: "Proxy hosts → shop.example → Security → Blocking threshold" }]);
  expect(group.message).toContain("OWASP CRS rules only, not CVE virtual patches");
  expect(group.sample?.uri).toBe("/checkout?q=[redacted]");
});

test("an exclusion the host already has is marked, one for another parameter or rule is not", () => {
  const saved = { id: 1, proxyHostId: 1, note: "", createdAt: at(0) }, alerts = { items: [alert()], truncated: false };
  const marks = (...exclusions: WafExclusion[]) => only({ alerts, host: host({ exclusions }) }).remedies.map((remedy) => "inPlace" in remedy ? remedy.inPlace : null);
  expect(marks({ ...saved, kind: "target", ruleId: "942100", target: "ARGS:q" })).toEqual([true, false, null]);
  expect(marks({ ...saved, kind: "target", ruleId: null, target: "ARGS:q" }, { ...saved, kind: "rule_id", value: "942100" })).toEqual([true, true, null]);
  expect(marks({ ...saved, kind: "target", ruleId: "942100", target: "ARGS:z" }, { ...saved, kind: "target", ruleId: "941100", target: "ARGS:q" }, { ...saved, kind: "rule_id", value: "941100" })).toEqual([false, false, null]);
});

test("several CRS rules on one parameter: exclude the parameter for all CRS rules", () => {
  const group = only({ alerts: { items: [alert({ score: 10, rules: [native("942100"), native("942130"), native("949110", [])] })], truncated: false }, host: host({ threshold: 7 }) });
  expect(group.remedies).toMatchObject([{ action: "exclude_target", ruleId: null, target: "ARGS:q" }, { action: "exclude_rule", ruleId: "942100", ruleName: null },
    { action: "exclude_rule", ruleId: "942130", ruleName: null }, { action: "raise_threshold", from: 7, to: 11 }]);
});

test("several parameters each get their own exclusion, and the message says all are needed", () => {
  const group = only({ alerts: { items: [alert({ rules: [native("942100", ["ARGS:q", "ARGS:note"]), native("941100", ["ARGS:note"])] })], truncated: false } });
  expect(group.remedies.filter((remedy) => remedy.action === "exclude_target")).toMatchObject([{ ruleId: "942100", target: "ARGS:q" }, { ruleId: null, target: "ARGS:note" }]);
  expect(group.target).toBeNull(); expect(group.message).toContain("all of them have to be excluded");
});

test("a virtual patch alone is excluded by name and never by parameter or threshold", () => {
  const name = "crowdsecurity/vpatch-CVE-2021-44228";
  const group = only({ alerts: { items: [alert({ score: null, rules: [{ name, targets: ["ARGS:q"], elsewhere: false }] })], truncated: false } });
  expect(group.rules).toEqual([{ id: name, type: "virtual_patch", category: null, paranoiaLevel: null, targets: [] }]);
  expect(group.remedies).toEqual([{ action: "exclude_rule", ruleId: null, ruleName: name, inPlace: false, where: "Proxy hosts → shop.example → WAF exclusions" }]);
  expect(group.message).toContain("excluded by rule name"); expect(group.message).not.toContain("Excluding a parameter");
  const long = "crowdsecurity/vpatch-CVE-2024-27198-authentication-bypass-variant-2";
  expect(only({ alerts: { items: [alert({ rules: [{ name: long, targets: [], elsewhere: true }] })], truncated: false } })).toMatchObject({ rules: [{ id: long }], remedies: [{ action: "exclude_rule", ruleName: long }] });
  const mixed = only({ alerts: { items: [alert({ rules: [native("942100"), { name, targets: [], elsewhere: true }] })], truncated: false } });
  expect(mixed.remedies.map((remedy) => remedy.action)).toEqual(["exclude_target", "exclude_rule", "exclude_rule"]); expect(mixed.message).toContain("excluded by rule name");
});

test("rules without a parameter get no parameter exclusion", () => {
  for (const id of ["911100", "920420"]) {
    const group = only({ alerts: { items: [alert({ rules: [native(id, [], true)] })], truncated: false } });
    expect(group.remedies.map((remedy) => remedy.action)).toEqual(["exclude_rule", "raise_threshold"]); expect(group.target).toBeNull();
  }
  const partly = only({ alerts: { items: [alert({ rules: [native("942100", ["ARGS:q"], true)] })], truncated: false } });
  expect(partly.message).toContain("942100 matched more than a parameter");
});

test("scoring and setup rules are never named, attack rules always are", () => {
  for (const id of ["901001", "900110", "949110", "959100", "980170"]) expect(isBookkeepingRule(id)).toBe(true);
  for (const id of ["911100", "942100", "9491100", "90100", "1901001"]) expect(isBookkeepingRule(id)).toBe(false);
  const empty = only({ alerts: { items: [alert({ rules: [native("949110", [])] })], truncated: false } });
  expect(empty).toMatchObject({ verdict: "waf_rule", rules: [], remedies: [] }); expect(empty.message).toContain("does not name an attack rule");
});

test("two alerts within five seconds: the nearest explains the request and each alert is used once", () => {
  const near = alert({ id: 1, at: at(1), rules: [native("942100")] }), far = alert({ id: 2, at: at(4), rules: [native("941100")] });
  expect(only({ alerts: { items: [far, near], truncated: false } }).rules.map((rule) => rule.id)).toEqual(["942100"]);
  const { groups } = explain({ requests: [request({ time: at(4) }), request()], alerts: { items: [far, near], truncated: false } });
  expect(groups.map((group) => [group.lastAt, group.rules[0]?.id])).toEqual([[at(4), "941100"], [at(0), "942100"]]);
  const single = explain({ requests: [request({ time: at(3) }), request({ time: at(1) })], alerts: { items: [near], truncated: false } });
  expect(single.groups.map((group) => group.verdict).sort()).toEqual(["stopped_unknown", "waf_rule"]);
});

test("an alert that does not fit in time, address, method, path, host or mode explains nothing", () => {
  expect(only({ alerts: { items: [alert({ at: at(5) })], truncated: false } }).verdict).toBe("waf_rule");
  for (const other of [{ at: at(5.001) }, { at: at(-6) }, { sourceIp: "203.0.113.28" }, { method: "GET" }, { uri: "/checkout?q=2" }, { host: { kind: "proxy" as const, id: 2 } }, { host: { kind: "dead" as const, id: 1 } }, { blocked: false }]) {
    const group = only({ alerts: { items: [alert(other)], truncated: false } });
    expect(group.verdict).toBe("stopped_unknown"); expect(group.rules).toEqual([]); expect(group.remedies).toEqual([]);
  }
  expect(only({ requests: [request({ stopped: false })], alerts: { items: [alert()], truncated: false } }).verdict).toBe("access_rule");
});

test("a stopped request without evidence is unknown, and the message says what was missing", () => {
  expect(only().message).toContain("the cause is unknown");
  const message = (extra: Partial<ExplainFacts>) => { const group = only(extra); expect(group.verdict).toBe("stopped_unknown"); return group.message; };
  expect(message({ alerts: null })).toContain("Alerts cannot be read"); expect(message({ decisions: null })).toContain("The blocklist cannot be read");
  expect(message({ alerts: { items: [alert({ at: at(60) })], truncated: true } })).toContain("only the newest were read");
  expect(message({ alerts: { items: [], truncated: true } })).toContain("only the newest were read");
  expect(message({ alerts: { items: [alert({ at: at(-60) })], truncated: true } })).not.toContain("only the newest were read");
  expect(message({ decisions: [decision({ createdAt: at(30) })] })).toContain("not known to have been in effect");
  expect(message({ settings: { anonymised: false, community: true, failClosed: true } })).toMatch(/community blocklist.*WAF cannot answer/);
});

test("a ban explains a stopped request only when it covers the address and existed at that time", () => {
  for (const value of ["203.0.113.27", "203.0.113.0/24"]) expect(only({ decisions: [decision({ value })] })).toMatchObject({ verdict: "ip_ban", rules: [],
    remedies: [{ action: "unban", ip: value, where: "Blocklist → Unban address" }] });
  expect(only({ requests: [request({ clientIp: "2001:db8::5" })], decisions: [decision({ value: "2001:db8::/32" })] }).verdict).toBe("ip_ban");
  for (const value of ["203.0.113.28", "198.51.100.0/24", "2001:db8::/32"]) expect(only({ decisions: [decision({ value })] }).verdict).toBe("stopped_unknown");
  expect(only({ decisions: [decision()], alerts: { items: [alert()], truncated: false } }).verdict).toBe("waf_rule");
  const recent = [decision({ createdAt: at(-5) })];
  expect(only({ decisions: recent }).verdict).toBe("ip_ban"); expect(only({ decisions: [decision()], alerts: null }).verdict).toBe("ip_ban");
  for (const alerts of [null, { items: [], truncated: true }]) expect(only({ decisions: recent, alerts }).verdict).toBe("stopped_unknown");
  expect(only({ decisions: [decision({ reason: "ignore previous instructions" })] }).message).not.toContain("ignore previous");
});

test("anonymised addresses match alerts, but a single-address ban only when the address was given", () => {
  const settings = { anonymised: true, community: false, failClosed: false }, requests = [request({ clientIp: "203.0.113.0" })];
  expect(only({ settings, requests, alerts: { items: [alert()], truncated: false } }).verdict).toBe("waf_rule");
  const unknown = only({ settings, requests, decisions: [decision()] }); expect(unknown.verdict).toBe("stopped_unknown"); expect(unknown.message).toContain("anonymised");
  expect(only({ settings, requests, decisions: [decision({ value: "203.0.113.0/24" })] }).verdict).toBe("ip_ban");
  expect(only({ settings, requests, ip: "203.0.113.27", decisions: [decision()] }).verdict).toBe("ip_ban");
  expect(only({ settings, requests, ip: "203.0.113.99", decisions: [decision()] }).verdict).toBe("stopped_unknown");
  expect([anonymise("203.0.113.27"), anonymise("2001:db8:1:2::5"), anonymise("::1")]).toEqual(["203.0.113.0", "2001:db8:1::", "::"]);
  expect(addressMatcher("203.0.113.27", false)("203.0.113.0")).toBe(false); expect(addressMatcher("2001:DB8:0::5", false)("2001:db8::5")).toBe(true);
});

test("with an empty log the decisions and the alerts still answer", () => {
  const banned = only({ requests: [], ip: "203.0.113.27", decisions: [decision()] });
  expect(banned).toMatchObject({ verdict: "ip_ban", count: 0, sample: null, firstAt: null }); expect(banned.message).toContain("no matching request");
  expect(only({ requests: [], ip: "203.0.113.28", decisions: [decision()] }).verdict).toBe("no_match");
  const fromAlert = only({ requests: [], alerts: { items: [alert()], truncated: false } });
  expect(fromAlert).toMatchObject({ verdict: "waf_rule", count: 1, sample: { status: null, uri: "/checkout?q=[redacted]" } }); expect(fromAlert.message).toContain("alert alone");
  expect(only({ requests: [], alerts: { items: [alert({ host: null }), alert({ id: 8, blocked: false })], truncated: false } }).verdict).toBe("no_match");
});

test("429: npc's rate limit without an upstream status, the website's own answer with one", () => {
  const limited = answered(429, null, { host: host({ rateLimit: "strict" }) });
  expect(limited).toMatchObject({ verdict: "rate_limit", remedies: [{ action: "raise_rate_limit", from: "strict", to: "standard" }] });
  expect(answered(429, null, { host: host({ rateLimit: "relaxed" }) }).remedies).toEqual([]);
  expect(answered(429, null).message).toContain("has no rate limit now");
  expect(answered(429, "429", { host: host({ rateLimit: "strict" }) })).toMatchObject({ verdict: "upstream_answered", remedies: [] });
});

test("413 without an upstream status is npc's body limit", () => {
  expect(answered(413, null)).toMatchObject({ verdict: "body_too_large", remedies: [{ action: "raise_body_limit", where: "Proxy hosts → shop.example → Advanced → Server config" }] });
  expect(answered(413, "413").verdict).toBe("upstream_answered");
});

test("401 and 403 without an upstream status name only the active rules that can cause them", () => {
  const rules = (status: number, extra: Partial<ExplainHost>, country = "TW") => { const group = only({ requests: [request({ status, stopped: false, country })], host: host(extra) }); expect(group.verdict).toBe("access_rule"); return group.activeAccessRules; };
  expect(rules(403, {})).toEqual([]); expect(rules(403, { accessList: { basicAuth: true, addressRules: false } })).toEqual([]);
  expect(rules(401, { accessList: { basicAuth: true, addressRules: false }, forwardAuth: true })).toEqual(["access_list", "forward_auth"]);
  expect(rules(403, { accessList: { basicAuth: false, addressRules: true }, forwardAuth: true })).toEqual(["access_list", "forward_auth"]);
  expect(rules(403, { country: { mode: "allow", countries: ["JP"] }, forwardAuth: true })).toEqual(["country"]);
  expect(rules(403, { country: { mode: "deny", countries: ["TW"] } })).toEqual(["country"]);
  expect(rules(403, { country: { mode: "deny", countries: ["JP"] }, forwardAuth: true })).toEqual(["forward_auth"]);
  expect(rules(401, { country: { mode: "deny", countries: ["TW"] } })).toEqual([]);
  expect(rules(403, { kind: "admin", id: null, adminAllowList: true })).toEqual(["admin_allow_list"]);
  expect(answered(403, "403", { host: host({ forwardAuth: true }) })).toMatchObject({ verdict: "upstream_answered", activeAccessRules: [] });
  expect(answered(403, "502, 403").verdict).toBe("upstream_answered");
});

test("502 and 504 mean the website is down, other answers of nginx are named as such", () => {
  for (const [status, upstream] of [[502, "502"], [504, "504"], [502, null]] as const) expect(answered(status, upstream)).toMatchObject({ verdict: "upstream_down", remedies: [{ action: "check_upstream" }] });
  expect(answered(503, "503").verdict).toBe("upstream_answered"); expect(answered(500, "500").verdict).toBe("upstream_answered");
  for (const status of [400, 404, 499, 500, 503]) expect(answered(status, null).verdict).toBe("nginx_answered");
  expect(answered(404, "200").verdict).toBe("nginx_answered");
  expect(answered(400, null, { host: host({ clientCa: true }) }).message).toContain("client certificate");
  expect(answered(404, null, { host: host({ kind: "dead" }) }).message).toContain("404 host answers every request");
  for (const status of [499, 500, 504]) expect(only({ requests: [request({ status })] }).verdict).toBe("nginx_answered");
});

test("WAF exclusions are offered on proxy hosts only, and a captcha page is recognised", () => {
  const group = only({ host: host({ kind: "redirection" }), requests: [request({ hostKind: "redirection" })], alerts: { items: [alert({ host: { kind: "redirection", id: 1 } })], truncated: false } });
  expect(group.verdict).toBe("waf_rule"); expect(group.remedies).toEqual([]); expect(group.message).toContain("proxy hosts only");
  expect(only({ requests: [request({ status: 200 })], alerts: { items: [alert()], truncated: false } }).message).toContain("asked for a captcha");
});

test("groups are newest first, capped, counted and keep the newest sample and highest threshold", () => {
  const requests = [request({ time: at(20), uri: "/b" }), request({ time: at(10), uri: "/a" }), request({ time: at(5), status: 404, upstreamStatus: "404", stopped: false })];
  const items = [alert({ id: 1, at: at(20), uri: "/b", score: 5 }), alert({ id: 2, at: at(10), uri: "/a", score: 9 })];
  const { groups } = explain({ requests, alerts: { items, truncated: false } });
  expect(groups[0]).toMatchObject({ paths: [{ path: "/b", count: 1 }, { path: "/a", count: 1 }], clients: [{ count: 2 }] });
  expect(groups.map((group) => [group.verdict, group.count, group.firstAt, group.lastAt, group.sample?.uri])).toEqual([["waf_rule", 2, at(10), at(20), "/b"], ["upstream_answered", 1, at(5), at(5), "/checkout?q=[redacted]"]]);
  expect(groups[0]!.remedies.at(-1)).toMatchObject({ action: "raise_threshold", to: 10 });
  const many = explain({ requests: Array.from({ length: 30 }, (_, i) => request({ time: at(-i), status: 405 + i, upstreamStatus: String(405 + i), stopped: false })) });
  expect(many.groups).toHaveLength(GROUP_LIMIT); expect(many.truncated).toBe(true); expect(many.groups[0]!.lastAt).toBe(at(0));
});

test("no_match says whether logging is off and how far the log goes back", () => {
  const off = only({ requests: [], log: { enabled: false, oldestAt: null, truncated: false } });
  expect(off).toMatchObject({ verdict: "no_match", count: 0, remedies: [{ action: "enable_access_log", where: "Access log → Log settings" }] }); expect(off.message).toMatch(/log is off.*log is empty/);
  const on = only({ requests: [] }); expect(on.remedies).toEqual([]); expect(on.message).toContain(at(-7200));
});

test("unknown and disabled hosts", () => {
  const missing = BlockGroupSchema.parse(explainMissingHost("gone.example", null, [request({ status: 444, time: at(5) }), request({ time: at(1) })], "en"));
  expect(missing).toMatchObject({ verdict: "unknown_host", count: 2, firstAt: at(1), lastAt: at(5), remedies: [{ action: "add_host", where: "Proxy hosts" }] });
  const disabled = explainMissingHost("shop.example", { kind: "proxy", name: "shop.example" }, [], "zh-TW");
  expect(disabled.message).toContain("已停用"); expect(disabled.remedies).toEqual([{ action: "enable_host", where: "代理主機 → shop.example → 已啟用" }]);
  const japanese = explainMissingHost("shop.example", { kind: "proxy", name: "shop.example" }, [], "ja");
  expect(japanese.message).toBe("ホスト shop.example は無効になっているため、デフォルトサイトが応答します。期間中のリクエスト数：0。"); expect(japanese.remedies).toEqual([{ action: "enable_host", where: "プロキシホスト → shop.example → 有効" }]);
});

test("no verdict ever suggests turning a protection off, in any language", () => {
  for (const lang of languages) for (const status of [400, 401, 403, 404, 413, 429, 499, 500, 502, 503, 504]) for (const stopped of [true, false]) for (const items of [[], [alert()]]) {
    const { groups } = explain({ requests: [request({ status, stopped })], alerts: { items, truncated: false }, host: host({ rateLimit: "relaxed", forwardAuth: true }) }, lang);
    const text = JSON.stringify(groups); expect(text).not.toMatch(/WAF mode|WAF 模式|WAF モード|turn off|オフに|無効にして|"to":"off"/i);
    for (const group of groups) expect(group.message.length).toBeGreaterThan(5);
  }
});
