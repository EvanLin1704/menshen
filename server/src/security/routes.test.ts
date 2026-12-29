import { expect, test } from "bun:test";
import { AlertPageSchema, AllowlistEntrySchema, AllowlistsSchema, AppsecRulesSchema, DecisionPageSchema, DecisionSchema,
  HubOperationResultSchema, HubStatusSchema, WafExclusionMutationResponseSchema, z } from "@npc/shared";
import { securityFixture } from "./testing";
import { SecurityStatusSchema } from "./area";
import { proxyInput } from "../hosts/testing";
import { durationMs } from "./decisions";
import { createAlerts } from "./alerts";

test("wired security reads adapt recorded cscli data, filter/page, cache rules, and expose dashboard state", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    const decisions = DecisionPageSchema.parse(await (await admin.request("/security/decisions?perPage=1&origin=cscli&type=ban&value=198.51.100.9")).json());
    expect(decisions.total).toBe(1); expect(decisions.items[0]?.reason).toBe("integration");
    expect(decisions.items[0]?.expiresAt).toBe("2026-10-30T12:01:59.000Z");
    expect(DecisionPageSchema.parse(await (await admin.request("/security/decisions?page=2&perPage=1")).json()).items).toHaveLength(0);
    const alerts = AlertPageSchema.parse(await (await admin.request("/security/alerts?ip=198.51.100.7&from=2026-10-29T18:05:40Z&to=2026-10-29T18:05:44Z")).json());
    expect(alerts.total).toBe(1); expect(alerts.items[0]?.appsec?.matchedRules).toContain("native_rule:944150");
    expect(alerts.items[0]?.appsec).toMatchObject({ uri: "/", method: "GET" });
    expect(AllowlistsSchema.parse(await (await admin.request("/security/allowlists")).json())[0]?.entries[0]?.expiresAt).toBeNull();
    expect(HubStatusSchema.parse(await (await admin.request("/security/hub")).json()).items.some((item) => item.type === "collections" && item.status === "installed")).toBe(true);
    const hub = HubStatusSchema.parse(await (await admin.request("/security/hub")).json());
    expect(hub.items.some((item) => item.name === "crowdsecurity/vpatch-cve-2002-1131")).toBe(false);
    for (let i = 0; i < 2; i++) expect(AppsecRulesSchema.parse(await (await admin.request("/security/appsec-rules")).json()).length).toBeGreaterThan(0);
    expect(f.commands.filter((args) => args[0] === "appsec-rules")).toHaveLength(1);
    f.advance(300001); await admin.request("/security/appsec-rules");
    expect(f.commands.filter((args) => args[0] === "appsec-rules")).toHaveLength(2);
    const status = SecurityStatusSchema.parse(await (await admin.request("/security/status")).json());
    expect(status).toMatchObject({ running: true, lapi: true, activeDecisions: 1, alertsLast24h: 2,
      hosts: { off: 0, detect: 0, block: 0 }, geoip: { available: false, edition: null, updatedAt: null }, trustedProxiesCount: 0 });
    for (const path of ["/security/status?extra=1", "/security/decisions?type=ban&type=captcha", "/security/alerts?from=2026-10-31T00:00:00Z&to=2026-10-30T00:00:00Z", "/security/hub?x=1"]) expect((await admin.request(path)).status).toBe(400);
    for (const action of ["update", "upgrade"]) expect(HubOperationResultSchema.parse(await (await admin.request(`/security/hub/${action}`, "POST")).json()).outcome).toBe("unchanged");
  } finally { f.cleanup(); }
});

test("decision and allowlist mutations use argv-safe strings, encoded CIDRs, expiry and exact audit names", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    const decision = { value: "198.51.100.100/32", duration: "2m", type: "captcha", reason: "--help" };
    const created = await admin.request("/security/decisions", "POST", decision); expect(created.status).toBe(201);
    const item = DecisionSchema.parse(await created.json()); expect(item.reason).toBe("--help");
    expect(f.commands.find((args) => args[0] === "decisions" && args[1] === "add")).toContain("--reason=--help");
    expect((await admin.request(`/security/decisions/${item.id}`, "DELETE")).status).toBe(204);
    expect((await admin.request(`/security/decisions/${item.id}`, "DELETE")).status).toBe(404);
    const emptyReason = await admin.request("/security/decisions", "POST", { ...decision, reason: "" });
    expect(emptyReason.status).toBe(201); const defaulted = DecisionSchema.parse(await emptyReason.json());
    expect(defaulted.reason).toBe("manual 'ban' from 'npc'"); await admin.request(`/security/decisions/${defaulted.id}`, "DELETE");
    for (const value of ["198.51.100.0/24", "2001:db8::/32"]) {
      const response = await admin.request("/security/allowlists/npc-private/entries", "POST", { value, note: "--help", expiresAt: "2026-10-30T12:01:00.000Z" });
      expect(response.status).toBe(201); expect(AllowlistEntrySchema.parse(await response.json()).expiresAt).toBe("2026-10-30T12:01:00.000Z");
      expect((await admin.request(`/security/allowlists/npc-private/entries/${encodeURIComponent(value)}`, "DELETE")).status).toBe(204);
    }
    expect(f.commands.find((args) => args[0] === "allowlists" && args[1] === "add")).toContain("--comment=--help");
    await f.cli.allowlistsCreate("safe", "--help");
    expect(f.commands.at(-1)).toContain("--description=--help");
    expect((await admin.request("/security/allowlists/npc-private/entries", "POST", { value: "192.0.2.1", note: "", expiresAt: "2026-10-29T12:00:00Z" })).status).toBe(400);
    expect((await admin.request("/security/allowlists/missing/entries", "POST", { value: "192.0.2.1", note: "", expiresAt: null })).status).toBe(404);
    expect((await admin.request("/security/allowlists/npc-private/entries/198.51.100.0%252F24", "DELETE")).status).toBe(400);
    const actions = f.db.query<{ action: string }>("SELECT action FROM audit_log WHERE action LIKE 'security.%'").map((row) => row.action);
    for (const action of ["security.decisions.create", "security.decisions.delete", "security.allowlists.entries.create", "security.allowlists.entries.delete"]) expect(actions).toContain(action);
  } finally { f.cleanup(); }
});

test("unban checks the visible list then deletes every decision for an exact IP/range and audits the value", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    const values = ["203.0.113.9", "2001:db8::9", "203.0.113.0/24", "2001:db8::/64"];
    for (const value of values) {
      const first = await admin.request("/security/decisions", "POST", { value, type: "ban", duration: "4h", reason: "crowdsecurity/appsec-native" });
      expect(first.status).toBe(201);
      const second = DecisionSchema.parse(await (await admin.request("/security/decisions", "POST", { value, type: "captcha", duration: "4h", reason: "crowdsecurity/crowdsec-appsec-outofband" })).json());
      const visible = DecisionPageSchema.parse(await (await admin.request(`/security/decisions?value=${encodeURIComponent(value)}`)).json());
      expect(visible.items.map((item) => item.id)).toEqual([second.id]);
      const before = f.commands.length;
      const response = await admin.request("/security/decisions/unban", "POST", { value });
      expect(response.status).toBe(204); expect(await response.text()).toBe("");
      expect(f.commands.slice(before)).toEqual([["decisions", "list", "--limit=0"],
        ["decisions", "delete", value.includes("/") ? "--range" : "--ip", value]]);
      const remaining = DecisionPageSchema.parse(await (await admin.request(`/security/decisions?value=${encodeURIComponent(value)}`)).json());
      expect(remaining.total).toBe(0);
      const missingStart = f.commands.length;
      const missing = await admin.request("/security/decisions/unban", "POST", { value });
      expect(missing.status).toBe(404); expect(await missing.json()).toMatchObject({ error: { code: "not_found" } });
      expect(f.commands.slice(missingStart)).toEqual([["decisions", "list", "--limit=0"]]);
    }
    expect(DecisionPageSchema.parse(await (await admin.request("/security/decisions")).json()).items.map((item) => item.value)).toEqual(["198.51.100.9"]);
    const audit = f.db.query<{ actor_id: number; object_type: string; object_id: number | null; diff: string }>(
      "SELECT actor_id, object_type, object_id, diff FROM audit_log WHERE action = 'security.decisions.unban' ORDER BY id");
    expect(audit).toEqual(values.map((value) => ({ actor_id: admin.session.user.id, object_type: "security", object_id: null, diff: JSON.stringify({ value }) })));
  } finally { f.cleanup(); }
});

test("unban rejects malformed inputs, extra queries and missing CSRF before running cscli", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(); const before = f.commands.length;
    for (const input of [{}, { value: "--all" }, { value: "203.0.113.9; id" }, { value: "203.0.113.9/33" },
      { value: "203.0.113.9", id: 1 }, { value: ["203.0.113.9"] }]) {
      const response = await admin.request("/security/decisions/unban", "POST", input);
      expect(response.status).toBe(400); expect(await response.json()).toMatchObject({ error: { code: "validation" } });
    }
    expect((await admin.request("/security/decisions/unban?extra=1", "POST", { value: "198.51.100.9" })).status).toBe(400);
    const login = await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "test-password-123456" });
    expect(login.status).toBe(200);
    const cookie = login.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    expect((await f.raw("/security/decisions/unban", "POST", { value: "198.51.100.9" }, { Cookie: cookie })).status).toBe(403);
    expect(f.commands).toHaveLength(before);
    expect(f.db.query("SELECT id FROM audit_log WHERE action = 'security.decisions.unban'")).toHaveLength(0);
  } finally { f.cleanup(); }
});

test("exclusions enforce parent ownership, host binding, strict inputs, atomic audit and apply failure envelopes", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const role of ["operator", "viewer"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    const operator = await f.identity("operator@example.test"); const viewer = await f.identity("viewer@example.test");
    const own = z.object({ item: z.object({ id: z.number() }) }).parse(await (await operator.request("/proxy-hosts", "POST", proxyInput)).json()).item.id;
    const other = z.object({ item: z.object({ id: z.number() }) }).parse(await (await admin.request("/proxy-hosts", "POST", { ...proxyInput, domainNames: ["other.test"] })).json()).item.id;
    const body = { kind: "path", value: "/safe/", note: "exception" };
    expect((await operator.request(`/proxy-hosts/${other}/waf-exclusions`, "POST", body)).status).toBe(403);
    expect((await viewer.request(`/proxy-hosts/${own}/waf-exclusions`, "POST", body)).status).toBe(403);
    const before = f.appsecCalls();
    const created = await operator.request(`/proxy-hosts/${own}/waf-exclusions`, "POST", body); expect(created.status).toBe(201);
    const result = WafExclusionMutationResponseSchema.parse(await created.json()); expect(result.apply.status).toBe("applied"); expect(f.appsecCalls()).toBe(before + 1);
    expect((await viewer.request(`/proxy-hosts/${own}/waf-exclusions`)).status).toBe(200);
    expect((await admin.request(`/proxy-hosts/${other}/waf-exclusions/${result.item.id}`, "DELETE")).status).toBe(404);
    expect((await operator.request(`/proxy-hosts/${own}/waf-exclusions`, "POST", { ...body, proxyHostId: other })).status).toBe(400);
    expect((await operator.request(`/proxy-hosts/${own}/waf-exclusions`, "POST", body)).status).toBe(409);
    f.rejectAppsec(true);
    const removed = await operator.request(`/proxy-hosts/${own}/waf-exclusions/${result.item.id}`, "DELETE"); expect(removed.status).toBe(200);
    expect(z.object({ item: z.null(), apply: z.object({ status: z.literal("failed") }) }).parse(await removed.json()).item).toBeNull();
    expect(f.db.query("SELECT * FROM waf_exclusions")).toHaveLength(0);
    f.db.execute("CREATE TRIGGER reject_exclusion_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'private error'); END");
    expect((await operator.request(`/proxy-hosts/${own}/waf-exclusions`, "POST", body)).status).toBe(500);
    expect(f.db.query("SELECT * FROM waf_exclusions")).toHaveLength(0);
  } finally { f.cleanup(); }
});

test("all security routes require auth; viewer/operator writes and bearer read-only writes are forbidden", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const role of ["operator", "viewer"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    const identities = [await f.identity("viewer@example.test"), await f.identity("operator@example.test")];
    const routes: [string, string][] = [
      ...["status", "decisions", "alerts", "allowlists", "hub", "appsec-rules", "geoip", "ips", "trusted-proxies"].map((path): [string, string] => ["GET", `/security/${path}`]),
      ["POST", "/security/decisions"], ["DELETE", "/security/decisions/1"], ["POST", "/security/decisions/unban"], ["POST", "/security/allowlists/npc-private/entries"],
      ["DELETE", "/security/allowlists/npc-private/entries/192.0.2.1"], ["POST", "/security/hub/update"], ["POST", "/security/hub/upgrade"],
      ["POST", "/security/geoip/update"], ["POST", "/security/ips/rules/update"], ["POST", "/security/trusted-proxies/refresh"], ["GET", "/proxy-hosts/1/waf-exclusions"],
      ["POST", "/proxy-hosts/1/waf-exclusions"], ["DELETE", "/proxy-hosts/1/waf-exclusions/1"],
    ];
    for (const [method, path] of routes) {
      expect((await f.raw(path, method)).status).toBe(401);
      for (const identity of identities) {
        const response = await identity.request(path, method);
        if (method === "GET") expect([200, 404]).toContain(response.status);
        else if (!path.includes("waf-exclusions") || identity.session.user.role === "viewer") expect(response.status).toBe(403);
      }
    }
    const token = z.object({ token: z.string() }).parse(await (await admin.request("/api-tokens", "POST", { name: "Read", scopes: ["read"], expiresAt: "2026-11-01T00:00:00Z" })).json()).token;
    expect((await f.raw("/security/decisions", "POST", {}, { Authorization: `Bearer ${token}` })).status).toBe(403);
    expect((await f.raw("/security/status", "GET", undefined, { Authorization: `Bearer ${token}` })).status).toBe(200);
  } finally { f.cleanup(); }
});

test("Go remaining-duration parsing is bounded and rejects malformed tokens", () => {
  expect(durationMs("1h2m3.5s")).toBe(3723500); expect(durationMs("-1.5s")).toBe(-1500); expect(durationMs("2ms")).toBe(2);
  for (const value of ["", "x1s", "1s!", "1..2s", "1sfoo", "1".repeat(101)]) expect(() => durationMs(value)).toThrow();
});

test("range-sourced raw alerts adapt the prefix address to the public sourceIp field", async () => {
  const f = await securityFixture();
  try {
    const alerts = createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([{
      id: 1, scenario: "Range decision", source: { ip: "198.51.100.0/24", value: "198.51.100.0/24", scope: "Range" },
      created_at: f.now().toISOString(), events_count: 1,
    }]) });
    expect((await alerts.all())[0]?.sourceIp).toBe("198.51.100.0");
  } finally { f.cleanup(); }
});
