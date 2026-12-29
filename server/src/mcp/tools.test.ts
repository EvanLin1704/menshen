import { expect, test } from "bun:test";
import { join } from "node:path";
import { defaultRouting } from "@npc/shared";
import type { z } from "@npc/shared";
import type { CliAlertsSchema } from "../crowdsec/cscli";
import { accessInput, proxyInput } from "../hosts/testing";
import { mcpFixture } from "./testing";
import * as schemas from "./schemas";

type Fixture = Awaited<ReturnType<typeof mcpFixture>>;
type RawAlert = z.output<typeof CliAlertsSchema>[number];
const secrets = { user: "plantedlistuser", listPassword: "planted-list-password-1", config: "planted_config_marker", csp: "planted-csp.example", auth: "planted-auth.internal", bot: `123456:${"P".repeat(35)}`,
  smtp: "planted-smtp-password", mail: "planted-recipient@mail.example", note: "planted exclusion note", captcha: "planted-captcha-secret", locationConfig: "planted_location_marker", certificate: "planted certificate error", header: "planted-header-value", dns: "planted-dns-api-token" };

async function created(f: Fixture, path: string, body: unknown) {
  const response = await f.administrator.request(path, "POST", body);
  if (response.status !== 201) throw new Error(`${path}: ${await response.text()}`);
}
async function seeded() {
  const f = await mcpFixture();
  await f.enable();
  const { token } = f.token();
  await created(f, "/access-lists", { ...accessInput, name: "office", auth: [{ username: secrets.user, password: secrets.listPassword }], clients: [{ directive: "allow", address: "203.0.113.0/24" }] });
  await created(f, "/proxy-hosts", { ...proxyInput, domainNames: ["shop.example", "*.shop.example"], accessListId: 1, wafMode: "block", rateLimitPreset: "strict", forwardAuthUrl: `http://${secrets.auth}:9091/verify`,
    customCsp: `default-src https://${secrets.csp}`, headerPreset: "custom", advancedConfig: `add_header X-Marker ${secrets.config};`,
    locations: [{ path: "/admin/", forwardScheme: "http", forwardHost: "127.0.0.1", forwardPort: 9000, advancedConfig: `add_header X-Marker ${secrets.locationConfig};` }] });
  await created(f, "/proxy-hosts/1/waf-exclusions", { kind: "rule_id", value: "942100", note: secrets.note });
  await created(f, "/proxy-hosts", { ...proxyInput, domainNames: ["old.example"], enabled: false });
  await created(f, "/redirection-hosts", { domainNames: ["go.example"], forwardScheme: "https", forwardDomainName: "shop.example", forwardHttpCode: 301, preservePath: true, blockExploits: false, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: `add_header X-Marker ${secrets.config};`, enabled: true });
  await created(f, "/dead-hosts", { domainNames: ["dead.example"], certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true });
  await created(f, "/streams", { incomingPort: 2222, forwardingHost: "127.0.0.1", forwardingPort: 22, tcpForwarding: true, udpForwarding: false, enabled: true });
  const recipients = { critical: [secrets.mail], high: [], medium: [], low: [] }, common = { enabled: true, threshold: "high", digestHour: 8, quietFrom: null, quietTo: null, routing: defaultRouting };
  await created(f, "/notifications/channels", { ...common, name: "bot", kind: "telegram", config: { chatId: "-1009876543210", threadId: null }, secret: secrets.bot });
  await created(f, "/notifications/channels", { ...common, name: "mail", kind: "email", config: { host: "smtp.example.com", port: 587, security: "starttls", username: secrets.mail, from: secrets.mail, recipients }, secret: secrets.smtp });
  await created(f, "/dns-credentials", { name: "dns", provider: "cloudflare", apiToken: secrets.dns });
  const captcha = await f.administrator.request("/settings", "PATCH", { security: { captcha: { provider: "turnstile", siteKey: "site" }, captchaSecretKey: secrets.captcha } });
  if (captcha.status !== 200) throw new Error(await captcha.text());
  f.db.execute(`INSERT INTO certificates(name, provider, challenge, key_type, domain_names, status, not_after, last_error, owner_user_id, created_at, updated_at)
    VALUES ('shop', 'acme', 'http-01', 'ec256', '["shop.example"]', 'failed', ?, ?, 1, ?, ?)`, [new Date(f.now().getTime() + 5 * 86400000).toISOString(), secrets.certificate, f.now().toISOString(), f.now().toISOString()]);
  return { ...f, secret: token };
}
const alertFor = (f: Fixture, ago: number, uri: string, rules: Record<string, string>, extra: Partial<RawAlert> = {}): RawAlert => {
  const time = new Date(f.now().getTime() - ago * 1000).toISOString();
  return { id: 50 + f.alerts.length, created_at: time, start_at: time, events_count: 1, decisions: null, scenario: "anomaly score block: sql_injection: 5, anomaly: 5, ", message: "WAF block: anomaly score block",
    source: { ip: "203.0.113.27", scope: "Ip", value: "203.0.113.27" }, meta: [{ key: "target_uri", value: JSON.stringify([uri]) }, { key: "method", value: '["GET"]' }, { key: "name", value: JSON.stringify(Object.keys(rules)) }],
    events: Object.entries(rules).map(([name, zones]) => ({ timestamp: time, meta: [{ key: "rule_name", value: name }, { key: "matched_zones", value: zones }, { key: "uri", value: uri }, { key: "target_fqdn", value: "shop.example" }] })), ...extra };
};

test("explain_block joins the real log line with the real alert and names rule, parameter and remedies", async () => {
  const f = await seeded();
  try {
    const uri = "/search?q=1%27%20or%201=1&session=abcdef0123456789abcdef0123456789";
    f.alerts.push(alertFor(f, 31, uri, { "native_rule:942100": "ARGS.q", "native_rule:949110": "TX.blocking_inbound_anomaly_score" }));
    f.log([{ ago: 30, extra: { host: "shop.example", uri, status: "403", upstreamStatus: "", stopped: "1" } }, { ago: 20, extra: { host: "shop.example", uri: "/fine", status: "200" } },
      { ago: 15, extra: { host: "shop.example", uri: "/private/x?token=abc", status: "403", upstreamStatus: "403" } }, { ago: 10, extra: { host: "shop.example", uri: "/basket", status: "403", upstreamStatus: "", stopped: "1" } }]);
    for (const host of ["shop.example", "SHOP.example", { kind: "proxy", id: 1 }, "www.shop.example"]) {
      const answer = await f.call(f.secret, "explain_block", { host }); expect(answer.isError).toBeUndefined();
      const output = schemas.ExplainOutputSchema.parse(answer.structuredContent);
      expect(output.host).toEqual({ kind: "proxy", id: 1, name: "shop.example" });
      expect(output.groups.map((group) => group.verdict)).toEqual(["stopped_unknown", "upstream_answered", "waf_rule"]);
      expect(output.groups[2]).toMatchObject({ target: "ARGS:q", rules: [{ id: "942100" }], sample: { uri: "/search?q=[redacted]&session=[redacted]", clientIp: "203.0.113.27" },
        remedies: [{ action: "exclude_target", ruleId: "942100", target: "ARGS:q", where: "代理主機 → shop.example → WAF 排除規則" }, { action: "exclude_rule" }, { action: "raise_threshold", from: 5, to: 6 }] });
    }
    const verdicts = async (args: Record<string, unknown>) => schemas.ExplainOutputSchema.parse((await f.call(f.secret, "explain_block", args)).structuredContent).groups.map((group) => group.verdict);
    expect(await verdicts({ host: "shop.example", pathPrefix: "/basket" })).toEqual(["stopped_unknown"]);
    expect(await verdicts({ host: "shop.example", ip: "203.0.113.28" })).toEqual(["no_match"]);
    expect(await verdicts({ host: "old.example" })).toEqual(["unknown_host"]);
    expect(await verdicts({ host: "nobody.example" })).toEqual(["unknown_host"]);
    expect(await verdicts({ host: "dead.example" })).toEqual(["no_match"]);
    expect((await f.administrator.request("/settings", "PATCH", { general: { language: "en" } })).status).toBe(200);
    expect((await f.call(f.secret, "explain_block", { host: "shop.example", pathPrefix: "/basket" })).content[0]!.text).toContain("the cause is unknown");
  } finally { f.cleanup(); }
});

test("unreadable alerts and decisions leave a stopped request unknown instead of failing or guessing", async () => {
  const f = await seeded();
  try {
    f.log([{ ago: 10, extra: { host: "shop.example", status: "403", upstreamStatus: "", stopped: "1" } }]);
    f.areas.security.alerts.evidence = () => Promise.reject(new Error("cscli failed")); f.areas.security.decisions.all = () => Promise.reject(new Error("cscli failed"));
    const [group] = schemas.ExplainOutputSchema.parse((await f.call(f.secret, "explain_block", { host: "shop.example" })).structuredContent).groups;
    expect(group?.verdict).toBe("stopped_unknown"); expect(group?.message).toMatch(/目前讀不到告警.*目前讀不到封鎖黑名單/);
  } finally { f.cleanup(); }
});

test("lists, details, log search, alerts, rules, review and overview return the documented fields", async () => {
  const f = await seeded();
  try {
    f.alerts.push(alertFor(f, 50, "/b?q=x", { "native_rule:942100": "ARGS.q" }, { message: "WAF out-of-band match: x", scenario: "anomaly score out-of-band: anomaly: 5, " }));
    f.alerts.push(alertFor(f, 40, "/a?q=x", { "native_rule:942100": "ARGS.q" }));
    f.log([...Array.from({ length: 6 }, (_, i) => ({ ago: 100 + i, extra: { host: "shop.example", status: "502", upstreamStatus: "502", uri: `/down/${i}` } })),
      { ago: 5, extra: { host: "shop.example", uri: "/login?email=a@b.example&next=/x", referer: "https://ref.example/p?secret=1", userAgent: "Bot reach me@evil.example" } }]);
    const hosts = schemas.ListHostsOutputSchema.parse((await f.call(f.secret, "list_hosts")).structuredContent);
    expect(hosts.hosts.map((host) => `${host.kind}:${host.id}:${host.enabled}`)).toEqual(["proxy:1:true", "proxy:2:false", "redirection:1:true", "dead:1:true", "stream:1:true"]);
    expect(schemas.ListHostsOutputSchema.parse((await f.call(f.secret, "list_hosts", { domain: "shop", kind: "proxy" })).structuredContent).total).toBe(1);
    const host = schemas.GetHostOutputSchema.parse((await f.call(f.secret, "get_host", { host: "shop.example" })).structuredContent);
    expect(host).toMatchObject({ hasAdvancedConfig: true, hasCustomCsp: true, access: { accessList: { id: 1, name: "office", basicAuth: true, addressRules: 1 }, forwardAuth: true, rateLimit: "strict" },
      waf: { mode: "block", blockingThreshold: 5, exclusions: [{ kind: "rule_id", ruleId: "942100" }] }, locations: [{ path: "/admin/", hasAdvancedConfig: true }] });
    expect(schemas.GetHostOutputSchema.parse((await f.call(f.secret, "get_host", { host: { kind: "stream", id: 1 } })).structuredContent).stream).toEqual({ tcp: true, udp: false, allowedSources: 0 });
    expect(hosts.hosts.map((item) => item.health)).toEqual([null, null, null, null, null]);
    f.db.execute("UPDATE proxy_hosts SET health_check = 1"); f.db.execute("UPDATE streams SET health_check = 1");
    const pending = { state: "pending" as const, since: null, checkedAt: null, error: null, httpStatus: null };
    expect(schemas.ListHostsOutputSchema.parse((await f.call(f.secret, "list_hosts")).structuredContent).hosts.map((item) => item.health)).toEqual([pending, null, null, null, pending]);
    for (const missing of [{ kind: "stream", id: 9 }, { kind: "proxy", id: 9 }, "none.example"]) expect((await f.call(f.secret, "get_host", { host: missing })).content[0]!.text).toBe("No such host.");
    const log = schemas.SearchLogOutputSchema.parse((await f.call(f.secret, "search_access_log", { host: "shop.example", limit: 1 })).structuredContent);
    expect(log.truncated).toBe(true); expect(log.items).toHaveLength(1);
    expect(log.items[0]).toMatchObject({ uri: "/login?email=[redacted]&next=[redacted]", referer: "https://ref.example/p?secret=[redacted]", userAgent: "Bot reach [redacted]" });
    expect(schemas.SearchLogOutputSchema.parse((await f.call(f.secret, "search_access_log", { status: "5xx" })).structuredContent).items).toHaveLength(6);
    const alerts = schemas.ListAlertsOutputSchema.parse((await f.call(f.secret, "list_waf_alerts", { host: "shop.example" })).structuredContent);
    expect(alerts.items.map((item) => [item.blocked, item.uri, item.score, item.rules[0]?.targets])).toEqual([[true, "/a?q=[redacted]", 5, ["ARGS:q"]], [false, "/b?q=[redacted]", 5, ["ARGS:q"]]]);
    const review = schemas.ReviewOutputSchema.parse((await f.call(f.secret, "review_configuration")).structuredContent);
    const found = new Set<string>(review.findings.map((finding) => finding.code));
    for (const code of ["certificate_failed", "certificate_expiring", "upstream_errors", "host_disabled", "admin_without_https", "certificate_missing"]) expect([code, found.has(code)]).toEqual([code, true]);
    const single = schemas.ReviewOutputSchema.parse((await f.call(f.secret, "review_configuration", { host: "old.example" })).structuredContent);
    expect(single.findings.map((finding) => finding.code)).toEqual(["host_disabled"]);
    const overview = schemas.OverviewOutputSchema.parse((await f.call(f.secret, "get_overview")).structuredContent);
    expect(overview).toMatchObject({ hosts: { proxy: { total: 2, enabled: 1 }, stream: { total: 1, enabled: 1 } }, waf: { block: 1, off: 0 }, notificationChannelsEnabled: 2, expiringCertificates: [{ name: "shop", daysLeft: 5 }], nginx: { running: true } });
  } finally { f.cleanup(); }
});

test("get_waf_rule describes installed CRS rules and named rules, and lists the hosts that exclude them", async () => {
  const f = await seeded();
  try {
    const directory = join(f.config.crowdsecDir, "data"); f.files.mkdir(directory);
    f.files.writeText(join(directory, "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"), await Bun.file(new URL("../crowdsec/fixtures/crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", import.meta.url)).text());
    const rule = schemas.GetRuleOutputSchema.parse((await f.call(f.secret, "get_waf_rule", { rule: "942100" })).structuredContent);
    expect(rule).toMatchObject({ type: "crs", category: "sqli", categoryName: "SQL 注入", paranoiaLevel: 1, excludedBy: [{ host: { kind: "proxy", id: 1, name: "shop.example" }, scope: "rule", target: null }] });
    expect(rule.checks).toContain("SQL Injection Attack");
    const [named] = await f.areas.security.rules.list();
    expect(schemas.GetRuleOutputSchema.parse((await f.call(f.secret, "get_waf_rule", { rule: named!.name })).structuredContent)).toMatchObject({ id: named!.name, category: null, excludedBy: [] });
    for (const absent of ["949110", "999999", "crowdsecurity/none"]) expect((await f.call(f.secret, "get_waf_rule", { rule: absent })).content[0]!.text).toBe("No such attack rule in the installed rule set.");
  } finally { f.cleanup(); }
});

test("no tool returns a planted secret, in results, in the audit log or in the server log", async () => {
  const f = await seeded();
  try {
    const uri = `/reset/${"c0ffee".repeat(6)}?token=${secrets.header}&mail=${secrets.mail}`;
    f.alerts.push(alertFor(f, 31, uri, { "native_rule:942100": "ARGS.token" }));
    f.log([{ ago: 30, extra: { host: "shop.example", uri, status: "403", upstreamStatus: "", stopped: "1", userAgent: `agent ${secrets.mail}`, referer: `https://a.example/?k=${secrets.header}` } }]);
    const calls: [string, Record<string, unknown>][] = [["get_overview", {}], ["review_configuration", {}], ["list_hosts", {}], ["search_access_log", {}], ["list_waf_alerts", {}], ["get_waf_rule", { rule: "942100" }],
      ...["shop.example", "old.example", "go.example", "dead.example", { kind: "stream", id: 1 }].flatMap((host): [string, Record<string, unknown>][] => [["get_host", { host }], ["review_configuration", { host }], ["explain_block", { host }]])];
    let text = "";
    for (const [name, args] of calls) text += (await f.rpc(f.secret, "tools/call", { name, arguments: args })).text;
    expect(text).toContain("shop.example"); expect(text).toContain("[redacted]"); expect(text).toContain("waf_rule");
    const audit = await (await f.administrator.request("/audit?action=mcp.call&perPage=100")).text();
    for (const planted of [...Object.values(secrets), f.secret, "-1009876543210", "c0ffeec0ffee", "npc.sqlite", f.config.dataDir, "smtp.example.com"]) {
      expect([planted, text.includes(planted)]).toEqual([planted, false]); expect([planted, audit.includes(planted)]).toEqual([planted, false]); expect([planted, f.lines.join("\n").includes(planted)]).toEqual([planted, false]);
    }
  } finally { f.cleanup(); }
});
