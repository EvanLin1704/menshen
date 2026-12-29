import { randomBytes } from "node:crypto";
import {
  ApiTokenCreatedSchema, ApiTokenPageSchema, IdParamsSchema, LoginRequestSchema, LoginResponseSchema,
  PageQuerySchema, PasswordChangeSchema, RecoveryCode, SessionInfoSchema, SetupRequestSchema, SetupStatusSchema,
  TotpConfirmResponseSchema, TotpConfirmSchema, TotpDisableSchema, TotpEnrollResponseSchema, TotpVerifyRequestSchema, z,
} from "@npc/shared";
import type { Language } from "@npc/shared";
import type { Context, Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { password } from "../adapters/password";
import { publicUser } from "../users";
import type { UserRow, UsersService } from "../users";
import type { AuthDependencies, AuditService, Principal } from "./types";
import type { ApiTokens } from "./api-tokens";
import { tokenInputSchema } from "./api-tokens";
import type { Sessions, SessionRow } from "./sessions";
import type { createSetup } from "./setup";
import type { createAuthMiddleware } from "./middleware";
import type { createLockout } from "./lockout";
import { body, conflict, constantEqual, forbidden, input, invalidCredentials, iso, noBody, notFound, opaque, query, requestIp, requestMeta, transaction } from "./common";
import { createRateLimiter } from "./rate-limit";
import { base32Encode, generateSecret, otpauthUrl, verify } from "./totp";
import { recordSuccessfulLogin } from "./login-events";
import { emitSafely, secondFactorDisabled } from "../events/emitters";

export function sessionLanguage(db: AuthDependencies["db"]): Language {
  const row = z.object({ value: z.string() }).optional().parse(db.query("SELECT value FROM settings WHERE key = 'general.language'")[0]);
  return row ? SessionInfoSchema.shape.language.parse(JSON.parse(row.value) as unknown) : "zh-TW";
}

interface RouteDependencies extends AuthDependencies {
  users: UsersService; sessions: Sessions; tokens: ApiTokens; audit: AuditService;
  setup: ReturnType<typeof createSetup>; middleware: ReturnType<typeof createAuthMiddleware>;
  lockout: ReturnType<typeof createLockout>;
}
const actorFor = (user: UserRow): Principal => ({ kind: "user", userId: user.id, role: user.role, label: user.email });
const totpContext = (id: number): string => `users:${id}:totp`;
const Count = z.strictObject({ total: z.number().int().nonnegative() });
const RecoveryRow = z.strictObject({ id: z.number().int().positive(), code_hash: z.string() });

export function registerAuth(app: Hono, deps: RouteDependencies): void {
  const { db, now, users, sessions, tokens, setup, middleware, lockout, audit, secrets } = deps;
  const guard = middleware.requireAuth, rate = createRateLimiter(now);
  let dummy: Promise<string> | undefined;
  const dummyHash = () => dummy ??= password.hash(opaque());
  const cookieOptions = (c: Context) => ({ httpOnly: true, sameSite: "Strict" as const, path: "/",
    secure: new URL(c.req.url).protocol === "https:" ||
      (c.req.header("X-Forwarded-Proto") === "https" && ["127.0.0.1", "::1"].includes(requestIp(c))) });
  const clearCookie = (c: Context) => deleteCookie(c, "npc_session", cookieOptions(c));
  const sessionInfo = (user: UserRow, row: SessionRow) => SessionInfoSchema.parse({ user: publicUser(user),
    csrfToken: row.csrf_token, expiresAt: row.expires_at, totpEnabled: user.totp_enabled === 1, language: sessionLanguage(db) });
  function issue(c: Context, user: UserRow) {
    const old = getCookie(c, "npc_session");
    if (old) sessions.revokeSecret(old);
    const created = sessions.create(user.id, { ip: requestIp(c), userAgent: c.req.header("User-Agent") ?? "" });
    return { user, ...created };
  }
  function deliver(c: Context, session: ReturnType<typeof issue>) {
    setCookie(c, "npc_session", session.secret, { ...cookieOptions(c), maxAge: Math.max(0, Math.floor((Date.parse(session.row.expires_at) - now()) / 1000)) });
    return sessionInfo(session.user, session.row);
  }
  function record(c: Context, action: string, user: UserRow, summary: string): void {
    audit.record({ actor: c.get("principal") ?? actorFor(user), action, objectType: "user", objectId: user.id, summary, ...requestMeta(c) });
  }
  const assertSnapshot = (c: Context, user: UserRow): UserRow => {
    const current = middleware.currentUser(c);
    if (!constantEqual(current.password_hash, user.password_hash) ||
      !constantEqual(current.totp_secret_enc ?? "", user.totp_secret_enc ?? "") || current.totp_enabled !== user.totp_enabled) throw invalidCredentials();
    return current;
  };
  function consumeTotp(user: UserRow, code: string): number {
    if (!user.totp_secret_enc) throw invalidCredentials();
    const step = verify(secrets.open(user.totp_secret_enc, totpContext(user.id)), code, now());
    if (step === null || (user.totp_last_step !== null && step <= user.totp_last_step)) throw invalidCredentials();
    db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", [step, user.id]);
    return step;
  }

  app.get("/api/v1/setup/status", async (c) => { await noBody(c); return c.json(SetupStatusSchema.parse({ required: !users.hasUsers() })); });
  app.post("/api/v1/setup", rate("setup"), middleware.anonymousCsrf, async (c) => {
    const complete = await setup.prepare(await body(c, SetupRequestSchema));
    const session = transaction(db, () => {
      const user = complete(); record(c, "setup.complete", user, "Initial admin created"); return issue(c, user);
    });
    return c.json(deliver(c, session), 201);
  });
  app.post("/api/v1/auth/login", rate("login"), middleware.anonymousCsrf, async (c) => {
    const data = await body(c, LoginRequestSchema), ip = requestIp(c);
    const initial = users.byEmail(data.email);
    const valid = await password.verify(data.password, initial?.password_hash ?? await dummyHash());
    const upgraded = valid && initial && /^\$2[aby]\$/.test(initial.password_hash) ? await password.hash(data.password) : undefined;
    const outcome = transaction(db, () => {
      const user = users.byEmail(data.email), locked = lockout.isLocked(data.email, ip);
      if (locked || !valid || !initial || !user || user.is_disabled || !constantEqual(user.password_hash, initial.password_hash)) {
        lockout.record(data.email, ip, false, locked ? "locked" : "password");
        audit.record({ actor: { kind: "system", role: "viewer", label: "authentication" }, action: "auth.login.failed",
          objectType: "user", summary: "Invalid credentials", ...requestMeta(c) });
        return null;
      }
      const old = getCookie(c, "npc_session"); if (old) sessions.revokeSecret(old);
      if (upgraded) db.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", [upgraded, iso(now()), user.id]);
      if (user.totp_enabled) {
        const challenge = sessions.create(user.id, { ip, userAgent: c.req.header("User-Agent") ?? "" }, true);
        return { kind: "totp" as const, challengeId: challenge.row.id };
      }
      lockout.record(user.email, ip, true, "success");
      db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", [iso(now()), user.id]);
      recordSuccessfulLogin(deps, audit, user, requestMeta(c), "Signed in");
      return { kind: "session" as const, session: issue(c, users.required(user.id)) };
    });
    if (!outcome) throw invalidCredentials();
    if (outcome.kind === "totp") { clearCookie(c); return c.json(LoginResponseSchema.parse(outcome)); }
    return c.json(LoginResponseSchema.parse({ kind: "session", session: deliver(c, outcome.session) }));
  });
  app.post("/api/v1/auth/totp", rate("challenge"), middleware.anonymousCsrf, async (c) => {
    const data = await body(c, TotpVerifyRequestSchema), challenge = sessions.challenge(data.challengeId);
    const user = challenge ? users.get(challenge.user_id) : undefined;
    if (!challenge || !user || user.is_disabled || !user.totp_enabled) throw invalidCredentials();
    let recoveryId: number | undefined;
    if ("recoveryCode" in data) {
      const rows = z.array(RecoveryRow).parse(db.query("SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", [user.id]));
      for (const row of rows) if (await password.verify(data.recoveryCode, row.code_hash)) recoveryId = row.id;
    }
    const outcome = transaction(db, () => {
      const current = users.get(user.id), pending = sessions.challenge(data.challengeId), ip = requestIp(c);
      if (!pending || !current || current.is_disabled || !current.totp_enabled ||
        !constantEqual(current.password_hash, user.password_hash) || !constantEqual(current.totp_secret_enc ?? "", user.totp_secret_enc ?? "")) return null;
      if (lockout.isLocked(current.email, ip)) { lockout.record(current.email, ip, false, "locked"); return null; }
      let accepted = false;
      if ("code" in data) {
        if (current.totp_secret_enc) {
          const step = verify(secrets.open(current.totp_secret_enc, totpContext(current.id)), data.code, now());
          if (step !== null && (current.totp_last_step === null || step > current.totp_last_step)) {
            db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", [step, current.id]); accepted = true;
          }
        }
      } else if (recoveryId !== undefined) {
        accepted = db.query("UPDATE recovery_codes SET used_at = ? WHERE id = ? AND user_id = ? AND used_at IS NULL RETURNING id", [iso(now()), recoveryId, current.id]).length === 1;
      }
      if (!accepted) { lockout.record(current.email, ip, false, "totp"); return null; }
      sessions.consumeChallenge(pending.id);
      lockout.record(current.email, ip, true, "success");
      db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", [iso(now()), current.id]);
      recordSuccessfulLogin(deps, audit, current, requestMeta(c), "Signed in with second factor");
      return issue(c, users.required(current.id));
    });
    if (!outcome) throw invalidCredentials();
    return c.json(deliver(c, outcome));
  });
  app.get("/api/v1/session", guard("viewer"), async (c) => {
    await noBody(c); const user = middleware.currentUser(c), id = c.get("authSessionId");
    if (id) { const row = sessions.get(id); if (!row) throw invalidCredentials(); return c.json(sessionInfo(user, row)); }
    const token = tokens.get(c.get("authTokenId") ?? 0); if (!token) throw invalidCredentials();
    return c.json(SessionInfoSchema.parse({ user: publicUser(user), csrfToken: "bearer", expiresAt: token.expires_at, totpEnabled: Boolean(user.totp_enabled), language: sessionLanguage(db) }));
  });
  app.post("/api/v1/auth/logout", guard("viewer"), async (c) => {
    await noBody(c);
    transaction(db, () => {
      const user = middleware.currentUser(c), id = c.get("authSessionId"), tokenId = c.get("authTokenId");
      if (id) sessions.revoke(id); if (tokenId !== undefined) tokens.revoke(tokenId);
      record(c, "auth.logout", user, "Signed out");
    });
    clearCookie(c); return c.body(null, 204);
  });
  app.post("/api/v1/auth/password", guard("viewer"), rate("credentials", true), async (c) => {
    const data = await body(c, PasswordChangeSchema), user = middleware.currentUser(c);
    if (!await password.verify(data.currentPassword, user.password_hash)) throw invalidCredentials();
    const hash = await password.hash(data.newPassword);
    transaction(db, () => {
      assertSnapshot(c, user);
      db.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", [hash, iso(now()), user.id]);
      sessions.revokeAllForUser(user.id, c.get("authSessionId"));
      record(c, "auth.password.change", user, "Password changed; other sessions revoked");
    });
    return c.body(null, 204);
  });
  app.post("/api/v1/auth/totp/enroll", guard("viewer"), rate("credentials", true), async (c) => {
    await noBody(c);
    const secret = transaction(db, () => {
      const user = middleware.currentUser(c); if (user.totp_enabled) throw conflict("TOTP already enabled");
      const secret = generateSecret();
      db.execute("UPDATE users SET totp_secret_enc = ?, totp_last_step = NULL, updated_at = ? WHERE id = ?", [secrets.seal(secret, totpContext(user.id)), iso(now()), user.id]);
      record(c, "auth.totp.enroll", user, "TOTP enrollment started"); return secret;
    });
    return c.json(TotpEnrollResponseSchema.parse({ secret, otpauthUrl: otpauthUrl("Menshen", middleware.currentUser(c).email, secret) }));
  });
  app.post("/api/v1/auth/totp/confirm", guard("viewer"), rate("credentials", true), async (c) => {
    const data = await body(c, TotpConfirmSchema), user = middleware.currentUser(c);
    if (user.totp_enabled || !user.totp_secret_enc) throw conflict("No pending TOTP enrollment");
    if (verify(secrets.open(user.totp_secret_enc, totpContext(user.id)), data.code, now()) === null) throw invalidCredentials();
    const codes = new Set<string>();
    while (codes.size < 10) { const code = base32Encode(randomBytes(5)); codes.add(RecoveryCode.parse(`${code.slice(0, 4)}-${code.slice(4)}`)); }
    const hashed: string[] = [];
    for (const code of codes) hashed.push(await password.hash(code));
    transaction(db, () => {
      const current = assertSnapshot(c, user); consumeTotp(current, data.code);
      db.execute("UPDATE users SET totp_enabled = 1, totp_confirmed_at = ?, updated_at = ? WHERE id = ?", [iso(now()), iso(now()), user.id]);
      db.execute("DELETE FROM recovery_codes WHERE user_id = ?", [user.id]);
      for (const hash of hashed) db.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", [user.id, hash]);
      sessions.revokeAllForUser(user.id, c.get("authSessionId"));
      record(c, "auth.totp.confirm", user, "TOTP enabled");
    });
    return c.json(TotpConfirmResponseSchema.parse({ recoveryCodes: [...codes] }));
  });
  app.post("/api/v1/auth/totp/disable", guard("viewer"), rate("credentials", true), async (c) => {
    const data = await body(c, TotpDisableSchema), user = middleware.currentUser(c);
    if (!user.totp_enabled || !await password.verify(data.password, user.password_hash)) throw invalidCredentials();
    transaction(db, () => {
      consumeTotp(assertSnapshot(c, user), data.code);
      db.execute("UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_confirmed_at = NULL, totp_last_step = NULL, updated_at = ? WHERE id = ?", [iso(now()), user.id]);
      db.execute("DELETE FROM recovery_codes WHERE user_id = ?", [user.id]);
      sessions.revokeAllForUser(user.id, c.get("authSessionId"));
      record(c, "auth.totp.disable", user, "TOTP disabled");
    });
    emitSafely(deps.events, deps.logger, () => secondFactorDisabled(user));
    return c.body(null, 204);
  });
  app.get("/api/v1/api-tokens", guard("viewer"), (c) => {
    const page = query(c, PageQuerySchema), user = middleware.currentUser(c);
    const { total } = Count.parse(db.query("SELECT count(*) AS total FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL", [user.id])[0]);
    return c.json(ApiTokenPageSchema.parse({ ...page, total, items: tokens.list(user.id, page.perPage, (page.page - 1) * page.perPage) }));
  });
  app.post("/api/v1/api-tokens", guard("viewer"), async (c) => {
    const data = await body(c, tokenInputSchema(now)), principal = c.get("principal");
    if (principal.kind === "api_token" && data.scopes.some((scope) => !principal.tokenScopes?.includes(scope))) throw forbidden();
    if (data.scopes.includes("mcp") && (principal.kind !== "user" || principal.role !== "admin")) throw forbidden();
    const created = transaction(db, () => {
      const user = middleware.currentUser(c), token = tokens.create(user.id, data);
      audit.record({ actor: principal, action: "api_token.create", objectType: "api_token", objectId: token.id, summary: "API token created",
        diff: { name: token.name, scopes: token.scopes, expiresAt: token.expiresAt }, ...requestMeta(c) }); return token;
    });
    return c.json(ApiTokenCreatedSchema.parse(created), 201);
  });
  app.delete("/api/v1/api-tokens/:id", guard("viewer"), async (c) => {
    await noBody(c); const { id } = input(IdParamsSchema, c.req.param());
    transaction(db, () => {
      const user = middleware.currentUser(c), token = tokens.get(id);
      if (!token) throw notFound();
      if (token.user_id !== user.id && user.role !== "admin") throw forbidden();
      tokens.revoke(id);
      audit.record({ actor: c.get("principal"), action: "api_token.revoke", objectType: "api_token", objectId: id, summary: "API token revoked", ...requestMeta(c) });
    });
    return c.body(null, 204);
  });
}
