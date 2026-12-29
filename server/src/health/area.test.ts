import { expect, test } from "bun:test";
import { ApiErrorSchema, HealthStatusesSchema, ProxyHostMutationResponseSchema, defaultRouting, z } from "@npc/shared";
import { proxyInput, wiredFixture } from "../hosts/testing";
import { migrateCore } from "../main";

const streamInput = { incomingPort: 19022, forwardingHost: "127.0.0.1", forwardingPort: 22, tcpForwarding: true, udpForwarding: false, enabled: true };

test("switching a check on and off through the API starts and ends it, and viewers can read the state", async () => {
  const f = await wiredFixture(), upstream = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (request) => new Response(null, { status: new URL(request.url).pathname === "/ready" ? 204 : 500 }) });
  try {
    f.areas.health.start();
    const admin = await f.admin(), read = async () => HealthStatusesSchema.parse(await (await admin.request("/health-checks")).json()).items;
    const until = async (state: string) => { for (let i = 0; i < 200; i++) { const items = await read(); if (items[0]?.state === state) return items; await Bun.sleep(10); } throw new Error(`Never ${state}`); };
    const input = { ...proxyInput, forwardPort: upstream.port };
    const created = ProxyHostMutationResponseSchema.parse(await (await admin.request("/proxy-hosts", "POST", input)).json()).item;
    expect([created.healthCheck, created.healthCheckPath]).toEqual([false, "/"]); expect(await read()).toEqual([]);
    const checked = await admin.request(`/proxy-hosts/${created.id}`, "PATCH", { ...input, healthCheck: true, healthCheckPath: "/ready" });
    expect(ProxyHostMutationResponseSchema.parse(await checked.json()).item).toMatchObject({ healthCheck: true, healthCheckPath: "/ready" });
    expect(await until("up")).toEqual([{ kind: "proxy", id: created.id, state: "up", since: "2026-10-30T12:00:00.000Z", checkedAt: "2026-10-30T12:00:00.000Z", error: null, httpStatus: 204 }]);
    expect((await admin.request("/users", "POST", { email: "viewer@example.test", name: "viewer", password: "role-password-123", role: "viewer" })).status).toBe(201);
    expect((await (await f.identity("viewer@example.test", "role-password-123")).request("/health-checks")).status).toBe(200);
    expect((await f.raw("/health-checks")).status).toBe(401);
    expect((await admin.request(`/proxy-hosts/${created.id}/disable`, "POST")).status).toBe(200); expect(await read()).toEqual([]);
    expect(f.db.query("SELECT * FROM host_health")).toEqual([]);
  } finally { await f.areas.health.stop(); await upstream.stop(true); f.cleanup(); }
});

test("the API refuses paths that could reach another address and checks on UDP-only streams", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    for (const healthCheckPath of ["http://169.254.169.254/", "/a b", "/x\r\nHost: evil"]) {
      const response = await admin.request("/proxy-hosts", "POST", { ...proxyInput, healthCheck: true, healthCheckPath });
      expect([response.status, String(ApiErrorSchema.parse(await response.json()).error.code)]).toEqual([400, "validation"]);
    }
    expect((await admin.request("/streams", "POST", { ...streamInput, tcpForwarding: false, udpForwarding: true, healthCheck: true })).status).toBe(400);
    expect((await admin.request("/streams", "POST", { ...streamInput, healthCheck: true })).status).toBe(201);
  } finally { f.cleanup(); }
});

test("channels from an earlier version keep their choices and get the new notifications", async () => {
  const f = await wiredFixture();
  try {
    const routing = Object.fromEntries(Object.entries(defaultRouting).filter(([type]) => !type.startsWith("host_")).map(([type, mode]) => [type, type === "advisory" ? "off" : mode]));
    f.db.execute(`INSERT INTO notification_channels(kind, name, enabled, config, routing, created_at, updated_at) VALUES ('telegram', 'Old', 0, '{"chatId":"1","threadId":null}', ?, ?, ?)`,
      [JSON.stringify(routing), "2026-10-30T12:00:00.000Z", "2026-10-30T12:00:00.000Z"]);
    expect(() => f.areas.notify.channels.list()).toThrow(z.ZodError);
    f.db.execute("DELETE FROM schema_migrations WHERE name = '0022_health_notifications.sql'"); migrateCore(f.db);
    expect(f.areas.notify.channels.list().items[0]!.routing).toEqual({ ...defaultRouting, advisory: "off" });
  } finally { f.cleanup(); }
});

test("the list's own refresh does not keep an unattended session signed in", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin(), seen = () => f.db.query("SELECT last_seen_at FROM sessions")[0]!["last_seen_at"];
    f.db.execute("UPDATE sessions SET last_seen_at = '2026-10-30T11:00:00.000Z'");
    expect((await admin.request("/health-checks")).status).toBe(200); expect(seen()).toBe("2026-10-30T11:00:00.000Z");
    expect((await admin.request("/proxy-hosts")).status).toBe(200); expect(seen()).toBe("2026-10-30T12:00:00.000Z");
    f.db.execute("UPDATE sessions SET last_seen_at = '2026-10-30T00:00:00.000Z'");
    expect((await admin.request("/health-checks")).status).toBe(401);
  } finally { f.cleanup(); }
});
