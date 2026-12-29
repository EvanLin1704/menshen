import { expect, test } from "bun:test";
import type { Role } from "@npc/shared";
import { codeAt, fixture, TEST_PASSWORD, TEST_SECRET } from "./test-fixture";
import { sha256 } from "./common";

for (const role of ["viewer", "operator", "admin"] satisfies Role[]) {
  test(`all 19 T1.1 routes: ${role}`, async () => {
    const f = fixture();
    try {
      await f.setup(); const actor = f.seed(role, `actor-${role}`), target = f.seed("viewer", "target");
      const token = "npc_" + "A".repeat(40), expiresAt = new Date(f.now() + 86400000).toISOString();
      const challenge = f.sessions.create(actor.id, { ip: "192.0.2.1" }, true);
      f.db.execute("INSERT INTO api_tokens (user_id, name, token_hash, prefix, scopes, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [actor.id, "Delete target", sha256(token), token.slice(0, 12), '["read","write"]', expiresAt, new Date(f.now()).toISOString()]);
      const mutations = role === "admin";
      const routes: { method: string; path: string; data?: unknown; status: number; prepare?: () => void }[] = [
        { method: "GET", path: "/setup/status", status: 200 },
        { method: "POST", path: "/setup", data: { email: "new@example.com", name: "New", password: TEST_PASSWORD }, status: 409 },
        { method: "POST", path: "/auth/login", data: { email: actor.email, password: TEST_PASSWORD }, status: 200 },
        { method: "POST", path: "/auth/totp", data: { challengeId: challenge.row.id, code: codeAt(TEST_SECRET, f.now()) }, status: 200,
          prepare: () => f.db.execute("UPDATE users SET totp_secret_enc = ?, totp_enabled = 1 WHERE id = ?", [f.secrets.seal(TEST_SECRET, `users:${actor.id}:totp`), actor.id]) },
        { method: "POST", path: "/auth/logout", status: 204 },
        { method: "GET", path: "/session", status: 200 },
        { method: "POST", path: "/auth/password", data: { currentPassword: TEST_PASSWORD, newPassword: TEST_PASSWORD }, status: 204 },
        { method: "POST", path: "/auth/totp/enroll", status: 200,
          prepare: () => f.db.execute("UPDATE users SET totp_enabled = 0, totp_last_step = NULL WHERE id = ?", [actor.id]) },
        { method: "POST", path: "/auth/totp/confirm", data: { code: codeAt(TEST_SECRET, f.now()) }, status: 200,
          prepare: () => f.db.execute("UPDATE users SET totp_secret_enc = ? WHERE id = ?", [f.secrets.seal(TEST_SECRET, `users:${actor.id}:totp`), actor.id]) },
        { method: "POST", path: "/auth/totp/disable", data: { password: TEST_PASSWORD, code: codeAt(TEST_SECRET, f.now()) }, status: 204,
          prepare: () => f.db.execute("UPDATE users SET totp_last_step = NULL WHERE id = ?", [actor.id]) },
        { method: "GET", path: "/users", status: 200 },
        { method: "POST", path: "/users", data: { email: "created@example.com", name: "Created", role: "viewer", password: TEST_PASSWORD }, status: mutations ? 201 : 403 },
        { method: "GET", path: `/users/${target.id}`, status: 200 },
        { method: "PATCH", path: `/users/${target.id}`, data: { name: "Updated" }, status: mutations ? 200 : 403 },
        { method: "DELETE", path: `/users/${target.id}`, status: mutations ? 204 : 403 },
        { method: "GET", path: "/api-tokens", status: 200 },
        { method: "POST", path: "/api-tokens", data: { name: "Token", scopes: ["read"], expiresAt }, status: 201 },
        { method: "DELETE", path: "/api-tokens/1", status: 204 },
        { method: "GET", path: "/audit", status: 200 },
      ];
      expect(routes).toHaveLength(19);
      for (const route of routes) {
        route.prepare?.();
        const response = await f.request(`/api/v1${route.path}`, route.method, route.data, f.headers(actor.id));
        expect({ route: `${route.method} ${route.path}`, status: response.status }).toEqual({ route: `${route.method} ${route.path}`, status: route.status });
      }
      const protectedRoutes = routes.filter((r) => !["/setup/status", "/setup", "/auth/login", "/auth/totp"].includes(r.path));
      for (const route of protectedRoutes) expect((await f.request(`/api/v1${route.path}`, route.method, route.data)).status).toBe(401);
      expect((await f.request("/api/v1/probe/operator", "GET", undefined, f.headers(actor.id))).status).toBe(role === "viewer" ? 403 : 200);
    } finally { f.cleanup(); }
  });
}
