import { expect, test } from "bun:test";
import { DeadHostInputSchema, ProposalFieldNameSchema, ProposalOperationSchema, ProxyHostInputSchema, RedirectionHostInputSchema, StreamInputSchema, z } from "@npc/shared";
import type { Proposal, ProposalField, ProposalFieldName, ProposalOperation } from "@npc/shared";
import { proposalFixture, site } from "./testing";
import type { ProposalFixture } from "./testing";

const using = async (work: (f: ProposalFixture) => Promise<void>) => { const f = await proposalFixture(); try { await work(f); } finally { f.cleanup(); } };
const fieldsOf = (proposal: Proposal, index = 0) => Object.fromEntries(proposal.changes.at(index)!.fields.map((field: ProposalField) => [field.name, [field.before, field.after, field.risk]]));
const names = (proposal: Proposal, index = 0): ProposalFieldName[] => proposal.changes.at(index)!.fields.map((field) => field.name);
const full = { ...site, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false,
  accessListId: null, certificateId: null, advancedConfig: "", enabled: true, locations: [] };
const errorOf = async (f: ProposalFixture, operations: readonly unknown[]) => {
  const answer = await f.attempt(operations);
  expect(answer.isError).toBe(true); expect(answer.structuredContent).toBeUndefined();
  return answer.content[0]!.text;
};

test("everything the contract lets an assistant set on a host is a field of the change list", () => {
  const known: readonly string[] = ProposalFieldNameSchema.options;
  for (const option of ProposalOperationSchema.options) {
    const shape: Record<string, unknown> = option.shape, value = shape["host"] ?? shape["changes"];
    if (value === undefined) continue;
    const keys = Object.keys(z.object({ shape: z.record(z.string(), z.unknown()) }).parse(value).shape);
    expect(keys.length).toBeGreaterThan(5);
    expect(keys.filter((key) => !known.includes(key))).toEqual([]);
  }
});

test("new hosts get the documented defaults, and the list shows every value that matters", () => using(async (f) => {
  const operations: ProposalOperation[] = [{ type: "create_proxy_host", host: site },
    { type: "create_redirection_host", host: { domainNames: ["old.test"], forwardDomainName: "shop.test" } },
    { type: "create_dead_host", host: { domainNames: ["gone.test"] } },
    { type: "create_stream", host: { incomingPort: 5432, forwardingHost: "10.0.0.9", forwardingPort: 5432 } }];
  const pending = await f.read(await f.propose(operations));
  expect(names(pending)).toEqual(["domainNames", "forwardScheme", "forwardHost", "forwardPort", "certificateId", "sslForced", "allowWebsocketUpgrade", "enabled", "wafMode"]);
  expect(fieldsOf(pending)).toMatchObject({ certificateId: [null, null, null], sslForced: [null, false, null], wafMode: [null, "detect", null], enabled: [null, true, "service_exposed"] });
  expect(fieldsOf(pending, 1)).toMatchObject({ forwardDomainName: [null, "shop.test", null], forwardScheme: [null, "auto", null], forwardHttpCode: [null, 301, null], preservePath: [null, true, null] });
  expect(fieldsOf(pending, 2)).toMatchObject({ domainNames: [null, ["gone.test"], null] });
  expect(fieldsOf(pending, 3)).toMatchObject({ incomingPort: [null, 5432, null], enabled: [null, true, "service_exposed"], tcpForwarding: [null, true, null], udpForwarding: [null, false, null] });
  expect(pending.changes.map((change) => change.subject)).toEqual([{ kind: "proxy", id: null, name: "shop.test" }, { kind: "redirection", id: null, name: "old.test" },
    { kind: "dead", id: null, name: "gone.test" }, { kind: "stream", id: null, name: ":5432" }]);
  expect(f.db.query("SELECT id FROM proxy_hosts")).toEqual([]);
  const applied = await f.carryOut(pending.id);
  expect([applied.status, applied.failure]).toEqual(["applied", null]);
  expect(applied.changes.map((change) => change.subject.id)).toEqual([1, 1, 1, 1]);
  const actor = f.areas.auth.administrator(1)!;
  expect(f.areas.hosts.proxy.get(1, actor)).toMatchObject({ ...site, wafMode: "detect", rateLimitPreset: "off", headerPreset: "basic", allowWebsocketUpgrade: true, http3: false, sslForced: false, certificateId: null, enabled: true, advancedConfig: "", customCsp: "", forwardAuthUrl: null });
  expect(f.areas.hosts.redirection.get(1, actor)).toMatchObject({ forwardHttpCode: 301, forwardScheme: "auto", preservePath: true, wafMode: "detect" });
  expect(f.areas.hosts.dead.get(1, actor)).toMatchObject({ domainNames: ["gone.test"], enabled: true });
  expect(f.areas.hosts.streams.get(1, actor)).toMatchObject({ tcpForwarding: true, udpForwarding: false, crowdsecBans: true });
}));

test("a new host shows chosen values, weaker ones with their risk, and turns HTTPS on with a certificate", () => using(async (f) => {
  const certificateId = await f.certificate(), accessListId = await f.create("/access-lists", { name: "Office", satisfyAny: false, passAuth: false, auth: [{ username: "u", password: "secret-password" }], clients: [] });
  const id = await f.propose([{ type: "create_proxy_host", host: { ...site, domainNames: ["www.example.test"], certificateId, accessListId, wafMode: "off", wafDisabledCategories: ["php"], wafBodyInspection: false, geoMode: "allow", geoCountries: ["TW"],
    locations: [{ path: "/api/", forwardScheme: "http", forwardHost: "fd00::1", forwardPort: 81 }] } }]);
  const proposal = await f.read(id);
  expect(fieldsOf(proposal)).toMatchObject({ certificateId: [null, { id: certificateId, name: "Fixture" }, null], accessListId: [null, { id: accessListId, name: "Office" }, null], sslForced: [null, true, null], http3: [null, true, null],
    wafMode: [null, "off", "waf_off"], wafDisabledCategories: [null, ["php"], "waf_weaker"], wafBodyInspection: [null, false, "waf_weaker"], geoMode: [null, "allow", null], geoCountries: [null, ["TW"], null],
    locations: [null, ["/api/ → http://[fd00::1]:81"], null] });
  expect(proposal.changes[0]!.risks).toEqual(["waf_off", "waf_weaker", "service_exposed"]);
  expect((await f.carryOut(id)).status).toBe("applied");
}));

test("an update keeps what the assistant cannot see and lists only what changes", () => using(async (f) => {
  const location = { path: "/keep/", forwardScheme: "http", forwardHost: "10.0.0.6", forwardPort: 81, advancedConfig: "proxy_read_timeout 61s;" };
  const host = await f.create("/proxy-hosts", { ...full, advancedConfig: "proxy_read_timeout 62s;", blockExploits: true, forwardAuthUrl: "https://auth.internal.test/check", headerPreset: "custom", customCsp: "default-src https:",
    locations: [location, { ...location, path: "/drop/" }] });
  const id = await f.propose([{ type: "update_proxy_host", id: host, changes: { forwardPort: 3001, wafMode: "block", locations: [{ path: "/keep/", forwardScheme: "http", forwardHost: "10.0.0.7", forwardPort: 82 }, { path: "/new/", forwardScheme: "https", forwardHost: "b.test", forwardPort: 443 }] } }]);
  const proposal = await f.read(id);
  expect(names(proposal)).toEqual(["forwardPort", "wafMode", "locations"]);
  expect(fieldsOf(proposal)).toEqual({ forwardPort: [3000, 3001, "destination_changed"], wafMode: ["off", "block", null],
    locations: [["/keep/ → http://10.0.0.6:81", "/drop/ → http://10.0.0.6:81"], ["/keep/ → http://10.0.0.7:82", "/new/ → https://b.test:443"], "deletes"] });
  expect(proposal.changes[0]).toMatchObject({ subject: { kind: "proxy", id: host, name: "shop.test" }, keepsAdvancedConfig: true, risks: ["deletes", "destination_changed"] });
  expect((await f.carryOut(id)).status).toBe("applied");
  const saved = f.areas.hosts.proxy.get(host, f.areas.auth.administrator(1)!);
  expect(saved).toMatchObject({ forwardPort: 3001, wafMode: "block", advancedConfig: "proxy_read_timeout 62s;", blockExploits: true, forwardAuthUrl: "https://auth.internal.test/check", headerPreset: "custom", customCsp: "default-src https:" });
  expect(saved.locations.map((item) => [item.path, item.forwardPort, item.advancedConfig])).toEqual([["/keep/", 82, "proxy_read_timeout 61s;"], ["/new/", 443, ""]]);
  expect(await errorOf(f, [{ type: "update_proxy_host", id: host, changes: { headerPreset: "strict" } }])).toContain("content security policy");
}));

test("redirections, 404 hosts and streams are updated, switched and deleted", () => using(async (f) => {
  const redirection = await f.create("/redirection-hosts", RedirectionHostInputSchema.parse({ domainNames: ["old.test"], forwardDomainName: "a.test", forwardScheme: "auto", forwardHttpCode: 301, preservePath: true, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, blockExploits: false, advancedConfig: "", enabled: true }));
  const dead = await f.create("/dead-hosts", DeadHostInputSchema.parse({ domainNames: ["gone.test"], certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true }));
  const stream = await f.create("/streams", StreamInputSchema.parse({ incomingPort: 5432, forwardingHost: "10.0.0.9", forwardingPort: 5432, tcpForwarding: true, udpForwarding: false, enabled: true, allowedSources: ["10.0.0.0/8"] }));
  const proxy = await f.create("/proxy-hosts", ProxyHostInputSchema.parse(full));
  const id = await f.propose([{ type: "update_redirection_host", id: redirection, changes: { forwardDomainName: "b.test" } }, { type: "update_dead_host", id: dead, changes: { domainNames: ["gone.test", "went.test"] } },
    { type: "update_stream", id: stream, changes: { allowedSources: [] } }, { type: "set_host_enabled", kind: "stream", id: stream, enabled: false }, { type: "delete_host", kind: "proxy", id: proxy }]);
  const proposal = await f.read(id);
  expect(proposal.changes.map((change) => change.risks)).toEqual([["destination_changed"], ["service_exposed"], ["access_opened"], ["service_stopped"], ["deletes"]]);
  expect(fieldsOf(proposal, 2)).toEqual({ allowedSources: [["10.0.0.0/8"], [], "access_opened"] });
  expect(fieldsOf(proposal, 3)).toEqual({ enabled: [true, false, "service_stopped"] });
  expect(fieldsOf(proposal, 4)).toEqual({ domainNames: [["shop.test"], null, null], forwardScheme: ["http", null, null], forwardHost: ["10.0.0.5", null, null], forwardPort: [3000, null, null], enabled: [true, null, null] });
  expect((await f.carryOut(id)).status).toBe("applied");
  const actor = f.areas.auth.administrator(1)!;
  expect(f.areas.hosts.redirection.get(redirection, actor).forwardDomainName).toBe("b.test");
  expect(f.areas.hosts.dead.get(dead, actor).domainNames).toEqual(["gone.test", "went.test"]);
  expect(f.areas.hosts.streams.get(stream, actor)).toMatchObject({ allowedSources: [], enabled: false });
  expect(f.db.query("SELECT id FROM proxy_hosts")).toEqual([]);
}));

test("WAF exclusions are added with a note that names the proposal, and removed", () => using(async (f) => {
  const host = await f.create("/proxy-hosts", full);
  const id = await f.propose([{ type: "add_waf_exclusion", proxyHostId: host, exclusion: { kind: "target", ruleId: "942100", target: "ARGS:q" } }, { type: "add_waf_exclusion", proxyHostId: host, exclusion: { kind: "path", value: "/" } }]);
  const proposal = await f.read(id);
  expect(proposal.changes.map((change) => change.risks)).toEqual([["waf_weaker"], ["waf_off"]]);
  expect([fieldsOf(proposal), fieldsOf(proposal, 1)]).toEqual([{ ruleId: [null, "942100", null], target: [null, "ARGS:q", "waf_weaker"] }, { path: [null, "/", "waf_off"] }]);
  expect(JSON.stringify(proposal)).not.toContain("提案");
  expect((await f.carryOut(id)).status).toBe("applied");
  expect(f.areas.security.exclusions.list(host).map((item) => item.note)).toEqual([`AI 助理提案 #${id}`, `AI 助理提案 #${id}`]);
  await f.ok(await f.administrator.request("/settings", "PATCH", { general: { language: "en" } }), 200);
  const removal = await f.propose([{ type: "remove_waf_exclusion", proxyHostId: host, exclusionId: 2 }, { type: "add_waf_exclusion", proxyHostId: host, exclusion: { kind: "rule_id", value: "941100" } }]);
  expect(fieldsOf(await f.read(removal))).toEqual({ path: ["/", null, null] });
  expect((await f.carryOut(removal)).status).toBe("applied");
  expect(f.areas.security.exclusions.list(host).map((item) => [item.kind, item.note])).toEqual([["target", `AI 助理提案 #${id}`], ["rule_id", `AI assistant proposal #${removal}`]]);
  expect(await errorOf(f, [{ type: "remove_waf_exclusion", proxyHostId: host, exclusionId: 2 }])).toContain("Operation 1 (remove_waf_exclusion) was refused");
}));

test("settings change only where they are named", () => using(async (f) => {
  const before = f.areas.settings.read();
  const id = await f.propose([{ type: "update_settings", settings: { security: { paranoiaLevel: 2 }, accessLog: { retentionDays: 3 }, autoUpdate: { geoip: false } } }]);
  expect(fieldsOf(await f.read(id))).toEqual({ paranoiaLevel: [1, 2, null], logRetentionDays: [7, 3, "logs_reduced"], autoUpdateGeoip: [true, false, "updates_off"] });
  expect((await f.carryOut(id)).status).toBe("applied");
  expect(f.areas.settings.read()).toEqual({ ...before, security: { ...before.security, paranoiaLevel: 2 }, logs: { ...before.logs, retentionDays: 3 }, updates: { ...before.updates, autoApply: { ...before.updates.autoApply, geoip: false } } });
  expect(f.audit("settings.update").at(-1)).toMatchObject({ actor_type: "user", actor_label: "admin@example.test" });
}));

test("operations that change nothing, refer to nothing or collide are refused with their number", () => using(async (f) => {
  const certificateId = await f.certificate(), host = await f.create("/proxy-hosts", full);
  const cases: [unknown[], string][] = [
    [[{ type: "update_proxy_host", id: host, changes: { forwardPort: 3000 } }], "Operation 1 (update_proxy_host) was refused: It changes nothing"],
    [[{ type: "set_host_enabled", kind: "proxy", id: host, enabled: true }], "It changes nothing"],
    [[{ type: "update_settings", settings: { security: { paranoiaLevel: 1 } } }], "It changes nothing"],
    [[{ type: "delete_host", kind: "dead", id: 9 }], "Operation 1 (delete_host) was refused"],
    [[{ type: "create_dead_host", host: { domainNames: ["free.test"] } }, { type: "create_proxy_host", host: site }], `Operation 2 (create_proxy_host) was refused: shop.test is already used by enabled proxy host ${host}`],
    [[{ type: "create_proxy_host", host: { ...site, domainNames: ["other.test"], certificateId } }], "The certificate does not cover other.test"],
    [[{ type: "create_proxy_host", host: { ...site, domainNames: ["www.example.test"], certificateId: 99 } }], "Operation 1 (create_proxy_host) was refused"],
    [[{ type: "create_proxy_host", host: { ...site, domainNames: ["b.test"], certificateId: { operation: 2 } } }, { type: "request_certificate", domainNames: ["b.test"], challenge: "http-01" }], "Operation 2 is not an earlier request_certificate operation"],
    [[{ type: "request_certificate", domainNames: ["b.test"], challenge: "http-01" }], "Operation 1 (request_certificate) was refused"],
    [[{ type: "update_proxy_host", id: host, changes: { sslForced: true } }], "sslForced, http3 and hstsEnabled need a certificate"],
    [[{ type: "update_proxy_host", id: host, changes: { wafRemediation: "captcha" } }], "The administrator has not set up the captcha"],
    [[{ type: "unban", address: "203.0.113.200" }], "Operation 1 (unban) was refused: There is no active ban for exactly this address"],
  ];
  for (const [operations, message] of cases) expect(await errorOf(f, operations)).toContain(message);
  expect(f.db.query("SELECT id FROM mcp_proposals")).toEqual([]);
}));

test("a disabled host may share a domain, and the admin host's domain is taken", () => using(async (f) => {
  const certificateId = await f.certificate();
  await f.create("/proxy-hosts", { ...full, enabled: false });
  expect((await f.read(await f.propose([{ type: "create_proxy_host", host: site }]))).status).toBe("pending");
  expect(await errorOf(f, [{ type: "create_proxy_host", host: site }, { type: "set_host_enabled", kind: "proxy", id: 1, enabled: true }])).toContain("Operation 2 (set_host_enabled) was refused: shop.test is already used");
  await f.ok(await f.administrator.request("/settings", "PATCH", { security: { adminHost: { enabled: true, domainName: "www.example.test", certificateId, http3: false, allowCidrs: [], clientCaCertificateId: null } } }), 200);
  expect(await errorOf(f, [{ type: "create_dead_host", host: { domainNames: ["www.example.test"] } }])).toContain("is the admin host's domain");
}));

test("a certificate requested in the same proposal is shown by its operation and used once it is issued", () => using(async (f) => {
  await f.acme(); f.issue();
  const id = await f.propose([{ type: "request_certificate", domainNames: ["example.test", "www.example.test"], challenge: "http-01" }, { type: "create_proxy_host", host: { ...site, domainNames: ["example.test"], certificateId: { operation: 1 } } }]);
  const proposal = await f.read(id);
  expect(proposal.changes[0]).toMatchObject({ subject: { kind: "certificate", id: null, name: "example.test" }, risks: [] });
  expect(fieldsOf(proposal, 1)).toMatchObject({ certificateId: [null, { operation: 1 }, null], sslForced: [null, true, null] });
  expect(f.db.query("SELECT id FROM certificates")).toEqual([]);
  const applied = await f.carryOut(id);
  expect([applied.status, applied.failure]).toEqual(["applied", null]);
  const host = f.areas.hosts.proxy.get(1, f.areas.auth.administrator(1)!);
  expect(f.db.query("SELECT id, status FROM certificates")).toEqual([{ id: host.certificateId, status: "issued" }]);
  expect(await errorOf(f, [{ type: "request_certificate", domainNames: ["b.test"], challenge: "http-01" }, { type: "create_proxy_host", host: { ...site, domainNames: ["c.test"], certificateId: { operation: 1 } } }])).toContain("Operation 2 (create_proxy_host) was refused: The certificate does not cover c.test");
}));

test("a health check can be proposed, is shown, and takes effect only after approval", () => using(async (f) => {
  const actor = f.areas.auth.administrator(1)!, hostId = await f.create("/proxy-hosts", { ...full, wafMode: "block" });
  const proposal = await f.read(await f.propose([{ type: "update_proxy_host", id: hostId, changes: { healthCheck: true, healthCheckPath: "/healthz" } },
    { type: "create_stream", host: { incomingPort: 5432, forwardingHost: "10.0.0.9", forwardingPort: 5432, healthCheck: true } }]));
  expect(fieldsOf(proposal)).toEqual({ healthCheck: [false, true, null], healthCheckPath: ["/", "/healthz", null] });
  expect(fieldsOf(proposal, 1)).toMatchObject({ healthCheck: [null, true, null] });
  expect(f.areas.hosts.proxy.get(hostId, actor).healthCheck).toBe(false);
  expect((await f.carryOut(proposal.id)).status).toBe("applied");
  expect(f.areas.hosts.proxy.get(hostId, actor)).toMatchObject({ healthCheck: true, healthCheckPath: "/healthz", wafMode: "block" });
  expect(await errorOf(f, [{ type: "create_stream", host: { incomingPort: 53, forwardingHost: "10.0.0.9", forwardingPort: 53, tcpForwarding: false, udpForwarding: true, healthCheck: true } }])).toContain("A health check needs TCP");
}));
