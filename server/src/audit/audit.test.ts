import { afterEach, beforeEach, expect, test } from "bun:test";
import { AuditPageSchema } from "@npc/shared";
import { fixture, parseJson } from "../auth/test-fixture";
import { redact } from "./service";

let f: ReturnType<typeof fixture>;
beforeEach(() => { f = fixture(); });
afterEach(() => { f.cleanup(); });

test("audit redacts nested secrets and bounds cycles/depth without leaking values", async () => {
  const { headers } = await f.setup();
  const secretKeys = ["token", "PASSWORD", "clientSecret", "apiKey", "Authorization", "cookie", "otp", "totpSecret"];
  const nested = Object.fromEntries(secretKeys.map((key) => [key, "sensitive-value"]));
  const cycle: Record<string, unknown> = { safe: "visible", nested: [nested] }; cycle.self = cycle;
  f.area.audit.record({ actor: { kind: "user", userId: 1, role: "admin", label: "admin@example.com" },
    action: "test.redaction", objectType: "user", objectId: 1, summary: "Redaction test", diff: cycle });
  const stored = f.db.query<{ diff: string }>("SELECT diff FROM audit_log WHERE action = 'test.redaction'")[0]?.diff ?? "";
  expect(stored).not.toContain("sensitive-value"); expect(stored).toContain("[Circular]"); expect(stored).toContain("visible");
  expect(stored.match(/\[REDACTED\]/g)).toHaveLength(secretKeys.length);
  const response = await f.request("/api/v1/audit?action=test.redaction", "GET", undefined, headers);
  expect(response.status).toBe(200); expect(AuditPageSchema.parse(await parseJson(response)).items).toHaveLength(1);
  expect(redact("x".repeat(70000))).toHaveLength(65536);
  expect(redact(Array.from({ length: 2000 }, () => 1))).toHaveLength(1000);
  expect(JSON.stringify(redact({ a: { b: { c: { d: { e: { f: { g: { h: { i: "deep" } } } } } } } } }))).toContain("[Truncated]");
});

test("audit filters are exact, timestamps inclusive and pagination stable", async () => {
  const { headers } = await f.setup(); f.advance(1000); const from = new Date(f.now()).toISOString();
  const actor = { kind: "user" as const, userId: 1, role: "admin" as const, label: "Admin actor" };
  f.area.audit.record({ actor, action: "host.update", objectType: "proxy_host", objectId: 10, summary: "First", ip: "192.0.2.1", requestId: "req-1" });
  f.advance(1000); const to = new Date(f.now()).toISOString();
  f.area.audit.record({ actor, action: "host.update", objectType: "proxy_host", objectId: 11, summary: "Second" });
  f.area.audit.record({ actor: { kind: "system", role: "admin", label: "Other" }, action: "other.update", objectType: "user", summary: "Other" });
  const filters = new URLSearchParams({ actor: actor.label, action: "host.update", objectType: "proxy_host", from, to, perPage: "1", page: "1" });
  const first = AuditPageSchema.parse(await parseJson(await f.request(`/api/v1/audit?${filters}`, "GET", undefined, headers)));
  expect(first.total).toBe(2); expect(first.items[0]?.objectId).toBe(11); expect(first.items[0]?.diff).toBeNull();
  filters.set("page", "2"); const second = AuditPageSchema.parse(await parseJson(await f.request(`/api/v1/audit?${filters}`, "GET", undefined, headers)));
  expect(second.items[0]?.objectId).toBe(10); expect(second.items[0]?.ip).toBe("192.0.2.1"); expect(second.items[0]?.requestId).toBe("req-1");
  filters.set("actor", "Admin"); expect(AuditPageSchema.parse(await parseJson(await f.request(`/api/v1/audit?${filters}`, "GET", undefined, headers))).total).toBe(0);
  expect((await f.request(`/api/v1/audit?from=${to}&to=${from}`, "GET", undefined, headers)).status).toBe(400);
  expect((await f.request("/api/v1/audit?unexpected=x", "GET", undefined, headers)).status).toBe(400);
  expect(AuditPageSchema.parse(await parseJson(await f.request("/api/v1/audit?actor=%27%20OR%201%3D1--", "GET", undefined, headers))).total).toBe(0);
});

test("audit rejects invalid service inputs and transactions roll back on audit failure", async () => {
  const { headers } = await f.setup();
  expect(() => f.area.audit.record({ actor: { kind: "system", role: "admin", label: "system" }, action: "x", objectType: "user", summary: "x", ip: "forged" })).toThrow();
  f.db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'test failure'); END");
  const before = f.users.required(1).name;
  const result = await f.request("/api/v1/users/1", "PATCH", { name: "Must rollback" }, headers);
  expect(result.status).toBe(500); expect(await result.text()).not.toContain("test failure"); expect(f.users.required(1).name).toBe(before);
});
