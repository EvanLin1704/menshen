import { expect, test } from "bun:test";
import { join } from "node:path";
import { IpsRulesUpdateSchema, IpsStatusSchema } from "@npc/shared";
import { securityFixture } from "./testing";

test("IPS endpoints enforce viewer/admin roles, CSRF, body/query validation and safe manual audits/events", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const role of ["viewer", "operator"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    for (const path of ["/security/ips", "/security/ips/rules/update"]) expect((await f.raw(path, path.endsWith("update") ? "POST" : "GET")).status).toBe(401);
    for (const role of ["viewer", "operator"]) {
      const identity = await f.identity(`${role}@example.test`);
      const read = await identity.request("/security/ips"); expect(read.status).toBe(200);
      expect(IpsStatusSchema.parse(await read.json())).toMatchObject({ installed: false, enabled: false, container: false, running: false, alertsLast24h: 0 });
      expect((await identity.request("/security/ips/rules/update", "POST")).status).toBe(403);
      expect((await identity.request("/security/ips", "PATCH", { enabled: true })).status).toBe(403);
    }
    for (const [path, method, body] of [["/security/ips?extra=1", "GET", undefined],
      ["/security/ips/rules/update?extra=1", "POST", undefined], ["/security/ips/rules/update", "POST", {}]] as const) {
      expect((await admin.request(path, method, body)).status).toBe(400);
    }
    const response = await admin.request("/security/ips/rules/update", "POST"); expect(response.status).toBe(200);
    expect(IpsRulesUpdateSchema.parse(await response.json()).outcome).toBe("failed");
    expect(f.db.query("SELECT actor_id, action FROM audit_log WHERE action = 'security.ips.rules.update'"))
      .toEqual([{ actor_id: admin.session.user.id, action: "security.ips.rules.update" }]);
    expect(f.areas.events.list({ page: 1, perPage: 10, type: "data_update_rolled_back" }).items[0]?.data).toMatchObject({ item: "ips", outcome: "failed", count: 0 });
    expect(JSON.stringify(f.db.query("SELECT * FROM events"))).not.toContain("alert tcp");
    const login = await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "test-password-123456" });
    const cookie = login.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    expect((await f.raw("/security/ips/rules/update", "POST", undefined, { Cookie: cookie })).status).toBe(403);
  } finally { f.cleanup(); }
});

test("an admin switches the IPS on and off with one audit entry per change", async () => {
  const f = await securityFixture(), flag = join(f.config.dataDir, "suricata/enabled");
  try {
    const admin = await f.admin();
    for (const body of [undefined, {}, { enabled: "true" }, { enabled: true, extra: 1 }]) expect((await admin.request("/security/ips", "PATCH", body)).status).toBe(400);
    expect(f.files.exists(flag)).toBe(false);
    for (const enabled of [true, true, false, false]) {
      const response = await admin.request("/security/ips", "PATCH", { enabled }); expect(response.status).toBe(200);
      expect(IpsStatusSchema.parse(await response.json()).enabled).toBe(enabled); expect(f.files.exists(flag, "file")).toBe(enabled);
    }
    expect(f.db.query<{ diff: string }>("SELECT diff FROM audit_log WHERE action = 'security.ips.update' ORDER BY id").map((row) => JSON.parse(row.diff) as unknown))
      .toEqual([{ enabled: true }, { enabled: false }]);
  } finally { f.cleanup(); }
});
