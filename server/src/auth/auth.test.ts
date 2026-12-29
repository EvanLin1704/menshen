import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import {
  ApiErrorCode, ApiErrorSchema, ApiTokenCreatedSchema, ApiTokenPageSchema, LoginResponseSchema, SessionInfoSchema,
  SetupStatusSchema, TotpConfirmResponseSchema, TotpEnrollResponseSchema, UserPageSchema,
} from "@npc/shared";
import { createAuthArea } from "./area";
import { password } from "../adapters/password";
import { ABSOLUTE_MS, IDLE_MS } from "./sessions";
import { createLockout } from "./lockout";
import { constantEqual, sha256 } from "./common";
import { codeAt, cookieFrom, fixture, parseJson, TEST_PASSWORD, TEST_SECRET } from "./test-fixture";

let f: ReturnType<typeof fixture>;
beforeEach(() => { f = fixture(); });
afterEach(() => { f.cleanup(); });
const errorCode = async (response: Response) => ApiErrorSchema.parse(await parseJson(response)).error.code;
const login = (email = "admin@example.com", headers: Record<string, string> = {}) =>
  f.request("/api/v1/auth/login", "POST", { email, password: TEST_PASSWORD }, headers);
async function enroll(headers: Record<string, string>) {
  const enrollment = TotpEnrollResponseSchema.parse(await parseJson(await f.request("/api/v1/auth/totp/enroll", "POST", undefined, headers)));
  const confirmation = await f.request("/api/v1/auth/totp/confirm", "POST", { code: codeAt(enrollment.secret, f.now()) }, headers);
  expect(confirmation.status).toBe(200);
  return { ...enrollment, ...TotpConfirmResponseSchema.parse(await parseJson(confirmation)) };
}
async function challenge() {
  const result = LoginResponseSchema.parse(await parseJson(await login()));
  if (result.kind !== "totp") throw new Error("Expected challenge");
  return result.challengeId;
}

describe("setup and transport boundaries", () => {
  test("migration constraints, indexes, setup without a code succeeds once and setup gate", async () => {
    expect(f.db.integrityCheck()).toBe(true);
    expect(f.lines).toHaveLength(0); f.area.startup(); expect(f.lines).toHaveLength(0);
    expect(f.db.query("SELECT key FROM settings WHERE key LIKE 'setup.%'")).toEqual([]);
    const indexes = f.db.query<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'").map((row) => row.name);
    for (const index of ["sessions_user_id", "sessions_expires_at", "login_attempts_email_ts", "login_attempts_ip_ts", "audit_log_ts", "audit_log_object"]) expect(indexes).toContain(index);
    expect((await f.request("/healthz")).status).toBe(200);
    expect(SetupStatusSchema.parse(await parseJson(await f.request("/api/v1/setup/status"))).required).toBe(true);
    for (const path of ["/api/v1/users", "/api/v1/auth/login", "/api/v1/setup-escape", "/api/v1/unknown"]) {
      const response = await f.request(path); expect(response.status).toBe(403); expect(await errorCode(response)).toBe(ApiErrorCode.SetupRequired);
    }
    expect((await f.request("/unknown")).status).not.toBe(403);
    createAuthArea(f.deps).startup(); expect(f.lines).toHaveLength(0);
    const { response, session } = await f.setup(); expect(response.status).toBe(201);
    expect(session.user.role).toBe("admin");
    expect(f.db.query("SELECT key FROM settings WHERE key LIKE 'setup.%'")).toEqual([{ key: "setup.completed_at" }]);
    createAuthArea(f.deps).startup(); expect(f.lines).toHaveLength(0);
    expect(SetupStatusSchema.parse(await parseJson(await f.request("/api/v1/setup/status"))).required).toBe(false);
    const second = await f.request("/api/v1/setup", "POST", { email: "x@example.com", name: "X", password: TEST_PASSWORD });
    expect(second.status).toBe(409); expect(await errorCode(second)).toBe(ApiErrorCode.Conflict);
    expect(f.db.query("SELECT id FROM users")).toHaveLength(1);
    expect((await f.request("/api/v1/users")).status).toBe(401);
  });
  test.each([false, true])("startup idempotently removes legacy setup tokens without logging (configured: %s)", async (configured) => {
    if (configured) await f.setup();
    for (const key of ["setup.token_hash", "setup.token_expires_at"]) {
      f.db.execute("INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)", [key, "legacy-token-value", new Date(f.now()).toISOString()]);
    }
    const preserved = f.db.query("SELECT * FROM settings WHERE key NOT IN ('setup.token_hash', 'setup.token_expires_at')");
    f.area.startup(); f.area.startup(); createAuthArea(f.deps).startup();
    expect(f.db.query("SELECT key FROM settings WHERE key IN ('setup.token_hash', 'setup.token_expires_at')")).toEqual([]);
    expect(f.db.query("SELECT * FROM settings")).toEqual(preserved);
    expect(f.lines).toEqual([]);
    expect(f.lines.join("\n")).not.toContain("first-run setup code");
    expect(f.users.hasUsers()).toBe(configured);
  });
  test("setup rejects the removed setupCode field with a strict validation error", async () => {
    const response = await f.request("/api/v1/setup", "POST", {
      setupCode: "obsolete-secret", email: "admin@example.com", name: "Admin", password: TEST_PASSWORD,
    });
    expect(response.status).toBe(400);
    const error = ApiErrorSchema.parse(await parseJson(response));
    expect(error.error.code).toBe(ApiErrorCode.Validation);
    expect(JSON.stringify(error)).not.toContain("obsolete-secret");
    expect(f.users.hasUsers()).toBe(false);
    expect((await f.setup()).response.status).toBe(201);
  });
  test("simultaneous setup hashes before the transaction and commits exactly one admin, session and audit entry", async () => {
    const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
    let hashing = 0;
    const original = password.hash;
    const spy = spyOn(password, "hash").mockImplementation(async (plain) => {
      const hash = await original(plain);
      if (++hashing === 2) entered.resolve();
      await resume.promise; return hash;
    });
    try {
      const payload = { email: "admin@example.com", name: "Admin", password: TEST_PASSWORD };
      const pending = Promise.all([f.request("/api/v1/setup", "POST", payload), f.request("/api/v1/setup", "POST", { ...payload, email: "other@example.com" })]);
      await entered.promise;
      expect(f.users.hasUsers()).toBe(false);
      f.db.execute("BEGIN IMMEDIATE"); f.db.execute("ROLLBACK");
      resume.resolve();
      const results = await pending;
      expect(results.map((r) => r.status).sort()).toEqual([201, 409]);
      for (const response of results) if (response.status === 409) expect(await errorCode(response)).toBe(ApiErrorCode.Conflict);
      expect(f.db.query("SELECT id FROM users WHERE role = 'admin'")).toHaveLength(1);
      expect(f.db.query("SELECT id FROM sessions")).toHaveLength(1);
      expect(f.db.query("SELECT id FROM audit_log WHERE action = 'setup.complete'")).toHaveLength(1);
    } finally { resume.resolve(); spy.mockRestore(); }
  });
  test("setup keeps anonymous CSRF protection before an admin exists", async () => {
    const payload = { email: "admin@example.com", name: "Admin", password: TEST_PASSWORD };
    for (const site of ["same-site", "cross-site", "invalid"]) {
      const response = await f.request("/api/v1/setup", "POST", payload, { "Sec-Fetch-Site": site });
      expect(response.status).toBe(403); expect(await errorCode(response)).toBe(ApiErrorCode.Forbidden);
    }
    expect(f.users.hasUsers()).toBe(false);
    expect((await f.setup()).response.status).toBe(201);
  });
  test("cookie attributes follow HTTPS, secrets are hashed and logout clears cookie", async () => {
    const setup = await f.setup("https://localhost/api/v1/setup");
    const header = setup.response.headers.get("Set-Cookie") ?? "";
    for (const part of ["HttpOnly", "SameSite=Strict", "Path=/", "Secure", "Max-Age=604800"]) expect(header).toContain(part);
    expect(setup.response.headers.get("Cache-Control")).toBe("no-store");
    expect(f.db.query("SELECT id FROM sessions")).toEqual([{ id: sha256(setup.cookie.slice("npc_session=".length)) }]);
    expect(f.users.required(1).password_hash).toStartWith("$argon2id$");
    const response = await login(undefined, { "X-Forwarded-Proto": "https" });
    expect(response.headers.get("Set-Cookie")).not.toContain("Secure");
    const session = LoginResponseSchema.parse(await parseJson(response));
    if (session.kind !== "session") throw new Error("Expected session");
    const headers = { Cookie: cookieFrom(response), "X-CSRF-Token": session.session.csrfToken };
    const logout = await f.request("https://localhost/api/v1/auth/logout", "POST", undefined, headers);
    expect(logout.status).toBe(204); expect(await logout.text()).toBe("");
    expect(logout.headers.get("Set-Cookie")).toContain("Max-Age=0");
    expect(logout.headers.get("Set-Cookie")).toContain("Secure");
    expect((await f.request("/api/v1/session", "GET", undefined, headers)).status).toBe(401);
  });
  test("only loopback peers can mark HTTP session and deletion cookies Secure with X-Forwarded-Proto", async () => {
    await f.setup();
    for (const [peer, proto, secure] of [
      ["127.0.0.1", "https", true], ["::1", "https", true],
      ["127.0.0.1", "http", false], ["127.0.0.1", "https,http", false],
      ["192.0.2.9", "https", false], ["::ffff:127.0.0.1", "https", false],
    ] as const) {
      const response = await f.request("/api/v1/auth/login", "POST", { email: "admin@example.com", password: TEST_PASSWORD }, { "X-Forwarded-Proto": proto }, peer);
      expect(response.status).toBe(200);
      expect(response.headers.get("Set-Cookie")?.includes("; Secure")).toBe(secure);
      const session = LoginResponseSchema.parse(await parseJson(response));
      if (session.kind !== "session") throw new Error("Expected session");
      const logout = await f.request("/api/v1/auth/logout", "POST", undefined,
        { Cookie: cookieFrom(response), "X-CSRF-Token": session.session.csrfToken, "X-Forwarded-Proto": proto }, peer);
      expect(logout.status).toBe(204);
      expect(logout.headers.get("Set-Cookie")?.includes("; Secure")).toBe(secure);
    }
  });
  test("strict bodies, bounded input, duplicate/unknown queries and safe errors", async () => {
    const { headers } = await f.setup();
    for (const data of [{ email: "admin@example.com", password: TEST_PASSWORD, role: "admin" }, { email: "bad", password: TEST_PASSWORD }, null, []]) {
      const response = await f.request("/api/v1/auth/login", "POST", data);
      expect(response.status).toBe(400); const text = await response.text(); expect(text).not.toContain(TEST_PASSWORD);
      expect(ApiErrorSchema.parse(JSON.parse(text) as unknown).error.details).toBeDefined();
    }
    for (const path of ["/api/v1/users?page=1&page=2", "/api/v1/users?extra=1", "/api/v1/users?page=1e2", "/api/v1/users/0", "/api/v1/users/1.5", "/api/v1/session?extra=1"]) {
      expect((await f.request(path, "GET", undefined, headers)).status).toBe(400);
    }
    expect((await f.request("/api/v1/auth/logout", "POST", {}, headers)).status).toBe(400);
    expect((await f.request("/api/v1/auth/login", "POST", { email: "a@example.com", password: "x".repeat(17000) })).status).toBe(400);
    expect((await f.app.request("/api/v1/auth/login", { method: "POST", body: "{", headers: { "Content-Type": "application/json" } })).status).toBe(400);
    expect((await f.app.request("/api/v1/auth/login", { method: "POST", body: "{}" })).status).toBe(400);
  });
});

describe("passwords, sessions and lockout", () => {
  test("ten-character passwords work for setup, login and password changes", async () => {
    const initial = "a".repeat(10), updated = "b".repeat(10);
    expect((await f.request("/api/v1/setup", "POST", { email: "admin@example.com", name: "Admin", password: initial })).status).toBe(201);
    const signed = await f.request("/api/v1/auth/login", "POST", { email: "admin@example.com", password: initial });
    expect(signed.status).toBe(200);
    const result = LoginResponseSchema.parse(await parseJson(signed));
    if (result.kind !== "session") throw new Error("Expected password session");
    const headers = { Cookie: cookieFrom(signed), "X-CSRF-Token": result.session.csrfToken };
    expect((await f.request("/api/v1/auth/password", "POST", { currentPassword: initial, newPassword: updated }, headers)).status).toBe(204);
    expect((await f.request("/api/v1/auth/login", "POST", { email: "admin@example.com", password: updated })).status).toBe(200);
  });
  test("a login paused during password verification cannot resurrect a disabled account", async () => {
    await f.setup();
    const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
    const original = password.verify;
    const spy = spyOn(password, "verify").mockImplementation(async (plain, hash) => {
      const valid = await original(plain, hash); entered.resolve(); await resume.promise; return valid;
    });
    try {
      const pending = login(); await entered.promise;
      f.db.execute("UPDATE users SET is_disabled = 1 WHERE id = 1"); resume.resolve();
      expect((await pending).status).toBe(401);
      expect(f.db.query("SELECT id FROM sessions")).toHaveLength(1);
    } finally { resume.resolve(); spy.mockRestore(); }
  });
  test("an admin demoted during asynchronous user creation cannot finish the mutation", async () => {
    const { headers } = await f.setup(); f.seed("admin", "second");
    const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
    const original = password.hash;
    const spy = spyOn(password, "hash").mockImplementation(async (plain) => {
      const hash = await original(plain); entered.resolve(); await resume.promise; return hash;
    });
    try {
      const pending = f.request("/api/v1/users", "POST", { email: "new@example.com", name: "New", role: "admin", password: TEST_PASSWORD }, headers);
      await entered.promise; f.db.execute("UPDATE users SET role = 'viewer' WHERE id = 1"); resume.resolve();
      expect((await pending).status).toBe(403); expect(f.users.byEmail("new@example.com")).toBeUndefined();
    } finally { resume.resolve(); spy.mockRestore(); }
  });
  test("wrong, unknown and disabled credentials have identical errors; email is case-insensitive", async () => {
    await f.setup(); const viewer = f.seed("viewer");
    f.db.execute("UPDATE users SET is_disabled = 1 WHERE id = ?", [viewer.id]);
    const results: string[] = [];
    for (const [email, password] of [["missing@example.com", TEST_PASSWORD], ["admin@example.com", "wrong password long enough"], [viewer.email, TEST_PASSWORD]]) {
      const response = await f.request("/api/v1/auth/login", "POST", { email, password }); expect(response.status).toBe(401); results.push(await response.text());
    }
    expect(new Set(results).size).toBe(1);
    expect((await login("ADMIN@EXAMPLE.COM")).status).toBe(200);
  });
  test("session rotation invalidates the supplied cookie; password change revokes other sessions and challenges", async () => {
    const setup = await f.setup();
    const rotated = await login(undefined, setup.headers); expect(rotated.status).toBe(200); expect(cookieFrom(rotated)).not.toBe(setup.cookie);
    expect((await f.request("/api/v1/session", "GET", undefined, setup.headers)).status).toBe(401);
    const session = LoginResponseSchema.parse(await parseJson(rotated)); if (session.kind !== "session") throw new Error("Expected session");
    const headers = { Cookie: cookieFrom(rotated), "X-CSRF-Token": session.session.csrfToken };
    const other = await login(); const pending = f.sessions.create(1, { ip: "192.0.2.1" }, true);
    expect((await f.request("/api/v1/auth/password", "POST", { currentPassword: "wrong password long enough", newPassword: "new password long enough" }, headers)).status).toBe(401);
    expect((await f.request("/api/v1/auth/password", "POST", { currentPassword: TEST_PASSWORD, newPassword: "new password long enough" }, headers)).status).toBe(204);
    expect((await f.request("/api/v1/session", "GET", undefined, headers)).status).toBe(200);
    expect((await f.request("/api/v1/session", "GET", undefined, { Cookie: cookieFrom(other) })).status).toBe(401);
    expect(f.sessions.challenge(pending.row.id)).toBeUndefined();
    expect((await login()).status).toBe(401);
    expect((await f.request("/api/v1/auth/login", "POST", { email: "admin@example.com", password: "new password long enough" })).status).toBe(200);
  });
  test("idle and absolute deadlines, touch at most once a minute, explicit revocation", async () => {
    await f.setup(); const session = f.sessions.create(1, { ip: "192.0.2.1" });
    f.advance(59999); expect(f.sessions.resolve(session.secret)?.last_seen_at).toBe(session.row.created_at);
    expect(f.sessions.get(session.row.id)?.last_seen_at).toBe(session.row.created_at);
    f.advance(1); expect(f.sessions.resolve(session.secret, false)?.last_seen_at).toBe(session.row.created_at);
    f.sessions.resolve(session.secret);
    expect(f.sessions.get(session.row.id)?.last_seen_at).toBe(new Date(f.now()).toISOString());
    f.advance(IDLE_MS); expect(f.sessions.resolve(session.secret)).toBeUndefined();
    const absolute = f.sessions.create(1, { ip: "192.0.2.1" });
    for (let elapsed = 0; elapsed < ABSOLUTE_MS - 3600000; elapsed += 3600000) { f.advance(3600000); expect(f.sessions.resolve(absolute.secret)).toBeDefined(); }
    f.advance(3600000); expect(f.sessions.resolve(absolute.secret)).toBeUndefined();
    const a = f.sessions.create(1, { ip: "192.0.2.1" }), b = f.sessions.create(1, { ip: "192.0.2.1" });
    f.sessions.revokeAllForUser(1, a.row.id); expect(f.sessions.resolve(a.secret)).toBeDefined(); expect(f.sessions.resolve(b.secret)).toBeUndefined();
    f.sessions.revoke(a.row.id); expect(f.sessions.resolve(a.secret)).toBeUndefined();
  });
  test("email lock lasts 15 minutes from threshold and requests do not extend it", async () => {
    await f.setup();
    for (let i = 0; i < 5; i++) {
      expect((await f.request("/api/v1/auth/login", "POST", { email: "ADMIN@example.com", password: "wrong password long enough" })).status).toBe(401);
      if (i < 4) f.advance(60000);
    }
    const locked = await login(); expect(locked.status).toBe(401); expect(await errorCode(locked)).toBe(ApiErrorCode.Unauthenticated);
    f.advance(14 * 60000); expect((await login()).status).toBe(401);
    f.advance(60000); expect((await login()).status).toBe(200);
    const lockout = createLockout(f.db, f.now);
    expect(lockout.isLocked("admin@example.com", "192.0.2.1")).toBe(false);
  });
  test("success resets only email failures, IP limit spans emails, prune is startup only", async () => {
    await f.setup(); const lockout = createLockout(f.db, f.now);
    for (let i = 0; i < 4; i++) lockout.record("admin@example.com", "192.0.2.1", false, "password");
    lockout.record("admin@example.com", "192.0.2.1", true, "success");
    for (let i = 0; i < 4; i++) lockout.record("admin@example.com", "192.0.2.1", false, "password");
    expect(lockout.isLocked("ADMIN@example.com", "192.0.2.1")).toBe(false);
    for (let i = 0; i < 12; i++) lockout.record(`user${i}@example.com`, "192.0.2.1", false, "password");
    expect(lockout.isLocked("new@example.com", "192.0.2.1")).toBe(true);
    expect(lockout.isLocked("new@example.com", "192.0.2.2")).toBe(false);
    f.advance(15 * 60000); expect(lockout.isLocked("new@example.com", "192.0.2.1")).toBe(false);
    f.advance(31 * 86400000); f.area.startup(); expect(f.db.query("SELECT id FROM login_attempts")).toHaveLength(0);
  });
  test("10/minute in-memory limits are per route and peer IP, never forwarded IP", async () => {
    await f.setup();
    for (let i = 0; i < 10; i++) expect((await f.request("/api/v1/auth/login", "POST", {}, { "X-Forwarded-For": `192.0.2.${i + 10}` })).status).toBe(400);
    const limited = await f.request("/api/v1/auth/login", "POST", {}); expect(limited.status).toBe(429); expect(limited.headers.get("Retry-After")).toBe("60");
    expect((await f.request("/api/v1/auth/login", "POST", {}, {}, "192.0.2.2")).status).toBe(400);
    expect((await f.request("/api/v1/auth/totp", "POST", {})).status).toBe(400);
    f.advance(60000); expect((await f.request("/api/v1/auth/login", "POST", {})).status).toBe(400);
    for (const path of ["/api/v1/setup", "/api/v1/auth/totp"]) {
      for (let i = 0; i < 10; i++) expect((await f.request(path, "POST", {})).status).toBe(400);
      expect((await f.request(path, "POST", {})).status).toBe(429);
    }
  });
});

describe("TOTP and recovery", () => {
  test("acceptance walk: setup → login → enroll/confirm → logout → challenge → token → bearer → CSRF rejection", async () => {
    const setup = await f.setup();
    const initial = await login(undefined, setup.headers), signed = LoginResponseSchema.parse(await parseJson(initial));
    if (signed.kind !== "session") throw new Error("Expected session");
    const headers = { Cookie: cookieFrom(initial), "X-CSRF-Token": signed.session.csrfToken };
    const enrollment = await enroll(headers);
    expect(f.users.required(1).totp_secret_enc).not.toContain(enrollment.secret);
    expect(f.users.required(1).totp_secret_enc).toStartWith("v1.");
    expect(f.db.query<{ code_hash: string }>("SELECT code_hash FROM recovery_codes").every((row) => row.code_hash.startsWith("$argon2id$"))).toBe(true);
    expect((await f.request("/api/v1/auth/logout", "POST", undefined, headers)).status).toBe(204);
    f.advance(30000); const challengeId = await challenge();
    expect((await f.request("/api/v1/session", "GET", undefined, { Cookie: `npc_session=${challengeId}` })).status).toBe(401);
    const verified = await f.request("/api/v1/auth/totp", "POST", { challengeId, code: codeAt(enrollment.secret, f.now()) });
    expect(verified.status).toBe(200); expect(f.sessions.challenge(challengeId)).toBeUndefined();
    const session = SessionInfoSchema.parse(await parseJson(verified));
    const currentHeaders = { Cookie: cookieFrom(verified), "X-CSRF-Token": session.csrfToken };
    const created = await f.request("/api/v1/api-tokens", "POST", { name: "Automation", scopes: ["read", "write"], expiresAt: new Date(f.now() + 86400000).toISOString() }, currentHeaders);
    expect(created.status).toBe(201); const token = ApiTokenCreatedSchema.parse(await parseJson(created));
    const bearer = await f.request("/api/v1/users", "GET", undefined, { Authorization: `Bearer ${token.token}` });
    expect(bearer.status).toBe(200); expect(UserPageSchema.parse(await parseJson(bearer)).total).toBe(1);
    const denied = await f.request("/api/v1/api-tokens", "POST", { name: "Denied", scopes: ["read"], expiresAt: token.expiresAt }, { Cookie: cookieFrom(verified) });
    expect(denied.status).toBe(403); expect(await errorCode(denied)).toBe(ApiErrorCode.Forbidden);
  });
  test("replay, expired challenges, recovery single use and concurrent recovery", async () => {
    const { headers } = await f.setup(), enrollment = await enroll(headers);
    const first = await challenge();
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: first, code: codeAt(enrollment.secret, f.now()) })).status).toBe(401);
    f.advance(30000);
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: first, code: codeAt(enrollment.secret, f.now()) })).status).toBe(200);
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: first, recoveryCode: enrollment.recoveryCodes[0] })).status).toBe(401);
    const expired = await challenge(); f.advance(300000);
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: expired, code: codeAt(enrollment.secret, f.now()) })).status).toBe(401);
    const one = await challenge(), two = await challenge(), recoveryCode = enrollment.recoveryCodes[0];
    const results = await Promise.all([f.request("/api/v1/auth/totp", "POST", { challengeId: one, recoveryCode }), f.request("/api/v1/auth/totp", "POST", { challengeId: two, recoveryCode })]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    expect(f.db.query("SELECT id FROM recovery_codes WHERE used_at IS NOT NULL")).toHaveLength(1);
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: await challenge(), recoveryCode })).status).toBe(401);
    expect((await f.request("/api/v1/auth/totp", "POST", { challengeId: await challenge(), recoveryCode: enrollment.recoveryCodes[1] })).status).toBe(200);
  });
  test("enroll/confirm cannot overwrite enabled TOTP; disable needs password and a fresh code", async () => {
    const { headers } = await f.setup(); const other = f.headers(1), enrollment = await enroll(headers);
    expect((await f.request("/api/v1/session", "GET", undefined, other)).status).toBe(401);
    expect((await f.request("/api/v1/auth/totp/enroll", "POST", undefined, headers)).status).toBe(409);
    expect((await f.request("/api/v1/auth/totp/confirm", "POST", { code: codeAt(enrollment.secret, f.now()) }, headers)).status).toBe(409);
    expect((await f.request("/api/v1/auth/totp/disable", "POST", { password: TEST_PASSWORD, code: codeAt(enrollment.secret, f.now()) }, headers)).status).toBe(401);
    f.advance(30000);
    expect((await f.request("/api/v1/auth/totp/disable", "POST", { password: "wrong password long enough", code: codeAt(enrollment.secret, f.now()) }, headers)).status).toBe(401);
    expect((await f.request("/api/v1/auth/totp/disable", "POST", { password: TEST_PASSWORD, code: codeAt(enrollment.secret, f.now()) }, headers)).status).toBe(204);
    expect(f.users.required(1).totp_secret_enc).toBeNull(); expect(f.users.required(1).totp_enabled).toBe(0);
    expect(f.db.query("SELECT id FROM recovery_codes")).toHaveLength(0);
    expect(LoginResponseSchema.parse(await parseJson(await login())).kind).toBe("session");
  });
  test("TOTP failures lock the account even when the password is correct", async () => {
    const { headers } = await f.setup(); const enrollment = await enroll(headers); const challengeId = await challenge();
    for (let i = 0; i < 5; i++) {
      expect((await f.request("/api/v1/auth/totp", "POST", { challengeId, code: codeAt(enrollment.secret, f.now()) })).status).toBe(401);
    }
    expect((await login()).status).toBe(401);
    f.advance(900000); expect((await login()).status).toBe(200);
  });
  test("concurrent OTP consumption and confirmation each succeed once", async () => {
    const { headers } = await f.setup();
    f.db.execute("UPDATE users SET totp_secret_enc = ? WHERE id = 1", [f.secrets.seal(TEST_SECRET, "users:1:totp")]);
    const results = await Promise.all([f.request("/api/v1/auth/totp/confirm", "POST", { code: codeAt(TEST_SECRET, f.now()) }, headers), f.request("/api/v1/auth/totp/confirm", "POST", { code: codeAt(TEST_SECRET, f.now()) }, headers)]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    expect(f.db.query("SELECT id FROM recovery_codes")).toHaveLength(10);
    f.advance(30000); const a = await challenge(), b = await challenge();
    const verified = await Promise.all([f.request("/api/v1/auth/totp", "POST", { challengeId: a, code: codeAt(TEST_SECRET, f.now()) }), f.request("/api/v1/auth/totp", "POST", { challengeId: b, code: codeAt(TEST_SECRET, f.now()) })]);
    expect(verified.map((r) => r.status).sort()).toEqual([200, 401]);
  });
});

describe("CSRF and bearer authentication", () => {
  test("CSRF and Fetch Metadata matrix, including anonymous and safe routes", async () => {
    const { headers } = await f.setup();
    for (const site of [undefined, "same-origin", "none", "same-site", "cross-site", "invalid"]) {
      for (const csrf of [undefined, "wrong", headers["X-CSRF-Token"]]) {
        const acceptedSite = site === undefined || site === "same-origin" || site === "none";
        const sent = { Cookie: headers.Cookie, ...(site === undefined ? {} : { "Sec-Fetch-Site": site }), ...(csrf === undefined ? {} : { "X-CSRF-Token": csrf }) };
        const response = await f.request("/api/v1/api-tokens", "POST", { name: "Matrix", scopes: ["read"], expiresAt: new Date(f.now() + 86400000).toISOString() }, sent);
        expect(response.status).toBe(acceptedSite && csrf === headers["X-CSRF-Token"] ? 201 : 403);
        expect((await f.request("/api/v1/session", "GET", undefined, sent)).status).toBe(acceptedSite ? 200 : 403);
      }
    }
    expect((await login(undefined, { "Sec-Fetch-Site": "cross-site" })).status).toBe(403);
    expect((await login(undefined, { Cookie: headers.Cookie })).status).toBe(403);
    expect((await f.request("/api/v1/setup/status", "GET", undefined, { "Sec-Fetch-Site": "same-site" })).status).toBe(403);
    expect(constantEqual("", "wrong")).toBe(false);
  });
  test("token scopes, role cap, expiry, touch, revocation and credential precedence", async () => {
    const { headers } = await f.setup(), viewer = f.seed("viewer"); const viewerHeaders = f.headers(viewer.id);
    async function token(scopes: ("read" | "write")[], as = headers) {
      return ApiTokenCreatedSchema.parse(await parseJson(await f.request("/api/v1/api-tokens", "POST", { name: "Token", scopes, expiresAt: new Date(f.now() + 86400000).toISOString() }, as)));
    }
    const read = await token(["read"]), write = await token(["write"]), both = await token(["read", "write"]), capped = await token(["read", "write"], viewerHeaders);
    const bearer = (value: string) => ({ Authorization: `Bearer ${value}` });
    expect(read.token).toMatch(/^npc_[A-Za-z0-9]{40}$/); expect(read.prefix).toBe(read.token.slice(0, 12));
    expect(f.db.query("SELECT token_hash FROM api_tokens WHERE id = ?", [read.id])).toEqual([{ token_hash: sha256(read.token) }]);
    expect((await f.request("/api/v1/users", "GET", undefined, bearer(read.token))).status).toBe(200);
    expect((await f.request("/api/v1/probe", "POST", undefined, bearer(read.token))).status).toBe(403);
    expect((await f.request("/api/v1/users", "GET", undefined, bearer(write.token))).status).toBe(403);
    expect((await f.request("/api/v1/probe", "POST", undefined, bearer(write.token))).status).toBe(200);
    expect((await f.request("/api/v1/probe", "POST", undefined, bearer(capped.token))).status).toBe(403);
    expect((await f.request("/api/v1/api-tokens", "POST", { name: "Escalate", scopes: ["read", "write"], expiresAt: write.expiresAt }, bearer(write.token))).status).toBe(403);
    expect((await f.request("/api/v1/users", "GET", undefined, { ...headers, Authorization: "Bearer invalid" })).status).toBe(401);
    expect((await f.request("/api/v1/users", "GET", undefined, { ...bearer(read.token), "Sec-Fetch-Site": "cross-site" })).status).toBe(403);
    const listed = ApiTokenPageSchema.parse(await parseJson(await f.request("/api/v1/api-tokens", "GET", undefined, headers)));
    expect(listed.total).toBe(3); expect(JSON.stringify(listed)).not.toContain(read.token); expect(JSON.stringify(listed)).not.toContain("token_hash");
    expect(SessionInfoSchema.parse(await parseJson(await f.request("/api/v1/session", "GET", undefined, bearer(read.token)))).csrfToken).toBe("bearer");
    const used = f.db.query("SELECT last_used_at FROM api_tokens WHERE id = ?", [read.id]);
    f.advance(59999); await f.request("/api/v1/users", "GET", undefined, bearer(read.token)); expect(f.db.query("SELECT last_used_at FROM api_tokens WHERE id = ?", [read.id])).toEqual(used);
    f.advance(1); await f.request("/api/v1/users", "GET", undefined, bearer(read.token)); expect(f.db.query("SELECT last_used_at FROM api_tokens WHERE id = ?", [read.id])).not.toEqual(used);
    expect((await f.request(`/api/v1/api-tokens/${read.id}`, "DELETE", undefined, viewerHeaders)).status).toBe(403);
    expect((await f.request(`/api/v1/api-tokens/${capped.id}`, "DELETE", undefined, headers)).status).toBe(204);
    expect((await f.request("/api/v1/users", "GET", undefined, bearer(capped.token))).status).toBe(401);
    expect((await f.request("/api/v1/auth/logout", "POST", undefined, bearer(both.token))).status).toBe(204);
    expect((await f.request("/api/v1/users", "GET", undefined, bearer(both.token))).status).toBe(401);
    f.advance(86400000); expect((await f.request("/api/v1/users", "GET", undefined, bearer(read.token))).status).toBe(401);
  });
  test("expiry is mandatory, in the future, at most 365 days using the injected clock", async () => {
    const { headers } = await f.setup();
    for (const expiresAt of [undefined, new Date(f.now()).toISOString(), new Date(f.now() + 365 * 86400000 + 1).toISOString()]) {
      expect((await f.request("/api/v1/api-tokens", "POST", { name: "Bad", scopes: ["read"], expiresAt }, headers)).status).toBe(400);
    }
    expect((await f.request("/api/v1/api-tokens", "POST", { name: "Max", scopes: ["read"], expiresAt: new Date(f.now() + 365 * 86400000).toISOString() }, headers)).status).toBe(201);
    for (const scopes of [[], ["read", "read"], ["admin"]]) expect((await f.request("/api/v1/api-tokens", "POST", { name: "Bad", scopes, expiresAt: new Date(f.now() + 1000).toISOString() }, headers)).status).toBe(400);
  });
});
