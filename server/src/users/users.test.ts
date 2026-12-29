import { afterEach, beforeEach, expect, test } from "bun:test";
import { ApiTokenCreatedSchema, UserPageSchema, UserSchema } from "@npc/shared";
import { fixture, parseJson, TEST_PASSWORD } from "../auth/test-fixture";

let f: ReturnType<typeof fixture>;
beforeEach(() => { f = fixture(); });
afterEach(() => { f.cleanup(); });

test("admin CRUD, case-insensitive uniqueness, safe projection and paging", async () => {
  const { headers } = await f.setup();
  const created = await f.request("/api/v1/users", "POST", { email: "test@example.com", name: "Test", password: TEST_PASSWORD, role: "operator" }, headers);
  expect(created.status).toBe(201); const user = UserSchema.parse(await parseJson(created));
  expect((await f.request("/api/v1/users", "POST", { email: "TEST@example.com", name: "Duplicate", password: TEST_PASSWORD, role: "viewer" }, headers)).status).toBe(409);
  const read = await f.request(`/api/v1/users/${user.id}`, "GET", undefined, headers);
  expect(UserSchema.parse(await parseJson(read))).toEqual(user);
  const updated = await f.request(`/api/v1/users/${user.id}`, "PATCH", { name: "Updated", role: "viewer" }, headers);
  expect(updated.status).toBe(200); expect(UserSchema.parse(await parseJson(updated)).role).toBe("viewer");
  expect((await f.request(`/api/v1/users/${user.id}`, "PATCH", { email: "ADMIN@example.com" }, headers)).status).toBe(409);
  for (const patch of [{ password_hash: "bad" }, { password: TEST_PASSWORD }, { totpEnabled: true }, {}]) {
    expect((await f.request(`/api/v1/users/${user.id}`, "PATCH", patch, headers)).status).toBe(400);
  }
  const response = await f.request("/api/v1/users?perPage=1&page=2", "GET", undefined, headers);
  const text = await response.text(), page = UserPageSchema.parse(JSON.parse(text) as unknown);
  expect(page.total).toBe(2); expect(page.items).toHaveLength(1); expect(page.items[0]?.id).toBe(user.id);
  for (const secret of ["password_hash", "totp_secret_enc", "totp_last_step", TEST_PASSWORD]) expect(text).not.toContain(secret);
  expect((await f.request(`/api/v1/users/${user.id}`, "DELETE", undefined, headers)).status).toBe(204);
  expect((await f.request(`/api/v1/users/${user.id}`, "GET", undefined, headers)).status).toBe(404);
});

test("self protection and last enabled admin guard cover delete, disable and demotion", async () => {
  const { headers } = await f.setup();
  expect((await f.request("/api/v1/users/1", "DELETE", undefined, headers)).status).toBe(409);
  expect((await f.request("/api/v1/users/1", "PATCH", { isDisabled: true }, headers)).status).toBe(409);
  expect((await f.request("/api/v1/users/1", "PATCH", { role: "viewer" }, headers)).status).toBe(409);
  const second = f.seed("admin", "second"), secondHeaders = f.headers(second.id);
  expect((await f.request(`/api/v1/users/${second.id}`, "PATCH", { isDisabled: true }, headers)).status).toBe(200);
  expect((await f.request("/api/v1/users/1", "PATCH", { role: "operator" }, headers)).status).toBe(409);
  for (const value of [{ role: "viewer" }, { isDisabled: true }]) expect(() => f.users.update(1, second.id, value)).toThrow("last enabled admin");
  expect(() => f.users.delete(1, second.id)).toThrow("last enabled admin");
  expect((await f.request(`/api/v1/users/${second.id}`, "PATCH", { isDisabled: false }, headers)).status).toBe(200);
  expect((await f.request("/api/v1/users/1", "PATCH", { role: "viewer" }, headers)).status).toBe(200);
  expect((await f.request("/api/v1/users/1", "DELETE", undefined, headers)).status).toBe(403);
  expect((await f.request("/api/v1/users", "GET", undefined, secondHeaders)).status).toBe(401);
});

test("disabling revokes sessions and tokens, and enabling does not resurrect them", async () => {
  const { headers } = await f.setup(), user = f.seed("operator"), personal = f.headers(user.id);
  const created = ApiTokenCreatedSchema.parse(await parseJson(await f.request("/api/v1/api-tokens", "POST", { name: "Personal", scopes: ["read", "write"], expiresAt: new Date(f.now() + 86400000).toISOString() }, personal)));
  const bearer = { Authorization: `Bearer ${created.token}` }, pending = f.sessions.create(user.id, { ip: "192.0.2.1" }, true);
  expect((await f.request(`/api/v1/users/${user.id}`, "PATCH", { isDisabled: true }, headers)).status).toBe(200);
  expect((await f.request("/api/v1/users", "GET", undefined, personal)).status).toBe(401);
  expect((await f.request("/api/v1/users", "GET", undefined, bearer)).status).toBe(401);
  expect(f.sessions.challenge(pending.row.id)).toBeUndefined();
  expect((await f.request(`/api/v1/users/${user.id}`, "PATCH", { isDisabled: false }, headers)).status).toBe(200);
  expect((await f.request("/api/v1/users", "GET", undefined, personal)).status).toBe(401);
  expect((await f.request("/api/v1/users", "GET", undefined, bearer)).status).toBe(401);
  expect((await f.request("/api/v1/auth/login", "POST", { email: user.email, password: TEST_PASSWORD })).status).toBe(200);
});

test("concurrent demotions preserve at least one enabled admin", async () => {
  const { headers } = await f.setup(), second = f.seed("admin", "second");
  const results = await Promise.all([
    f.request("/api/v1/users/1", "PATCH", { role: "viewer" }, headers),
    f.request(`/api/v1/users/${second.id}`, "PATCH", { role: "viewer" }, f.headers(second.id)),
  ]);
  expect(results.map((response) => response.status).sort()).toEqual([200, 409]);
  expect(f.db.query("SELECT id FROM users WHERE role = 'admin' AND is_disabled = 0")).toHaveLength(1);
});

test("deleting a user cascades credentials without deleting historical audit entries", async () => {
  const { headers } = await f.setup(), user = f.seed("viewer"), personal = f.headers(user.id);
  await f.request("/api/v1/api-tokens", "POST", { name: "Personal", scopes: ["read"], expiresAt: new Date(f.now() + 1000).toISOString() }, personal);
  f.db.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", [user.id, f.users.required(user.id).password_hash]);
  expect((await f.request(`/api/v1/users/${user.id}`, "DELETE", undefined, headers)).status).toBe(204);
  expect(f.db.query("SELECT id FROM sessions WHERE user_id = ?", [user.id])).toHaveLength(0);
  expect(f.db.query("SELECT id FROM api_tokens WHERE user_id = ?", [user.id])).toHaveLength(0);
  expect(f.db.query("SELECT id FROM recovery_codes WHERE user_id = ?", [user.id])).toHaveLength(0);
  expect(f.db.query("SELECT id FROM audit_log WHERE actor_id = ?", [user.id])).toHaveLength(1);
});
