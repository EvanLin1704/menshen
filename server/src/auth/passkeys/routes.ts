import {
  IdParamsSchema, PasskeyLoginOptionsSchema, PasskeyLoginResponseSchema, PasskeyRegistrationOptionsSchema,
  PasskeyRegistrationResponseSchema, PasskeyRenameSchema, PasskeysSchema, PasskeyTransportSchema, SessionInfoSchema, z,
} from "@npc/shared";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import type { Context, Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { readSecuritySettings } from "../../settings";
import { publicUser } from "../../users";
import type { UsersService } from "../../users";
import { body, conflict, constantEqual, forbidden, input, invalidCredentials, iso, noBody, opaque, requestIp, requestMeta, sha256, transaction } from "../common";
import type { createAuthMiddleware } from "../middleware";
import type { createLockout } from "../lockout";
import { createRateLimiter } from "../rate-limit";
import type { Sessions } from "../sessions";
import type { AuditService, AuthDependencies, Principal } from "../types";
import { createChallenges } from "./challenges";
import { relyingParty } from "./origin";
import { createPasskeyStore, publicPasskey, transportsFor } from "./store";
import { recordSuccessfulLogin } from "../login-events";
import { sessionLanguage } from "../routes";

interface Dependencies extends AuthDependencies {
  users: UsersService; sessions: Sessions; audit: AuditService;
  middleware: ReturnType<typeof createAuthMiddleware>; lockout: ReturnType<typeof createLockout>;
}
const Base64 = z.string().min(1).max(16384).regex(/^[A-Za-z0-9_-]+$/);
const Credential = z.object({ id: Base64.max(2048), rawId: Base64.max(2048), type: z.literal("public-key"),
  clientExtensionResults: z.record(z.string(), z.unknown()), response: z.object({ clientDataJSON: Base64 }).passthrough(),
}).passthrough();
const Registration = Credential.extend({ response: Credential.shape.response.extend({
  attestationObject: Base64, transports: z.array(PasskeyTransportSchema).max(7).optional(),
}) });
const Assertion = Credential.extend({ response: Credential.shape.response.extend({
  authenticatorData: Base64, signature: Base64, userHandle: Base64.optional(),
}) });
const cookieName = "npc_passkey_login";
const cookiePath = "/api/v1/auth/passkeys/login";
const handleFor = (id: number) => Buffer.from(sha256(`npc:webauthn:user:${id}`), "hex");

function checkCredential(data: z.infer<typeof Credential>): void {
  if (data.id !== data.rawId) throw invalidCredentials();
  let client: unknown;
  try { client = JSON.parse(Buffer.from(data.response.clientDataJSON, "base64url").toString("utf8")) as unknown; }
  catch { throw invalidCredentials(); }
  const parsed = z.object({ crossOrigin: z.literal(false).optional(), topOrigin: z.never().optional() }).safeParse(client);
  if (!parsed.success) throw invalidCredentials();
}

export function registerPasskeys(app: Hono, deps: Dependencies): void {
  const { db, now, sessions, users, middleware, audit, lockout } = deps;
  const store = createPasskeyStore(db, now), challenges = createChallenges(now), rate = createRateLimiter(now);
  const guard = middleware.requireAuth;
  const settings = () => readSecuritySettings(db);
  const party = (c: Context) => relyingParty(c, settings());
  function personal(c: Context) {
    const user = middleware.currentUser(c), id = c.get("authSessionId");
    if (!id || !sessions.resolve(getCookie(c, "npc_session") ?? "")) throw forbidden();
    return { user, id };
  }
  function record(c: Context, action: string, user: ReturnType<UsersService["required"]>, id?: number) {
    const actor: Principal = { kind: "user", userId: user.id, role: user.role, label: user.email };
    audit.record({ actor, action: `security.passkeys.${action}`, objectType: "passkey", ...(id === undefined ? {} : { objectId: id }),
      summary: `Passkey ${action}`, ...requestMeta(c) });
  }
  function checkLimit(userId: number) { if (store.list(userId).length >= 100) throw conflict("Passkey limit reached"); }
  app.post("/api/v1/auth/passkeys/register/options", guard("viewer"), rate("register", true), async (c) => {
    await noBody(c);
    const rp = party(c), { user, id } = personal(c); checkLimit(user.id);
    const options = await generateRegistrationOptions({ rpName: "Menshen", rpID: rp.rpID,
      userName: user.email, userDisplayName: user.name, userID: handleFor(user.id),
      attestationType: "none", supportedAlgorithmIDs: [-7, -257],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: store.list(user.id).map((row) => ({ id: row.credential_id, transports: transportsFor(row) })), timeout: 300000 });
    personal(c);
    challenges.put(`register:${id}`, { ...rp, challenge: options.challenge, sessionId: id, userId: user.id, passwordHash: user.password_hash });
    return c.json(PasskeyRegistrationOptionsSchema.parse(options));
  });
  app.post("/api/v1/auth/passkeys/register/verify", guard("viewer"), rate("register", true), async (c) => {
    const rp = party(c), { user, id } = personal(c), challenge = challenges.take(`register:${id}`, rp.origin, rp.rpID);
    const response = input(Registration, await body(c, PasskeyRegistrationResponseSchema)); checkCredential(response);
    let result;
    try { result = await verifyRegistrationResponse({ response: response as RegistrationResponseJSON,
      expectedChallenge: challenge.challenge, expectedOrigin: rp.origin, expectedRPID: rp.rpID,
      requireUserVerification: true, supportedAlgorithmIDs: [-7, -257] }); }
    catch { throw invalidCredentials(); }
    if (!result.verified) throw invalidCredentials();
    const credential = result.registrationInfo.credential;
    if (credential.id !== response.id) throw invalidCredentials();
    const item = transaction(db, () => {
      party(c); const current = personal(c);
      if (current.id !== challenge.sessionId || current.user.id !== challenge.userId ||
        !constantEqual(current.user.password_hash, challenge.passwordHash ?? "")) throw invalidCredentials();
      checkLimit(user.id);
      if (store.byCredential(credential.id)) throw conflict("Passkey already registered");
      const row = store.insert(user.id, credential, [...new Set(response.response.transports ?? [])]);
      record(c, "register", current.user, row.id); return publicPasskey(row);
    });
    return c.json(item, 201);
  });
  app.post("/api/v1/auth/passkeys/login/options", rate("login"), middleware.anonymousCsrf, async (c) => {
    await noBody(c); const rp = party(c);
    const factorId = c.req.header("X-NPC-Login-Challenge"), pending = factorId ? sessions.challenge(factorId) : undefined;
    const user = pending ? users.get(pending.user_id) : undefined;
    if (factorId && (!pending || !user || user.is_disabled || !user.totp_enabled)) throw invalidCredentials();
    if (!pending && !settings().passkeyLogin) throw forbidden();
    const options = await generateAuthenticationOptions({ rpID: rp.rpID, userVerification: "required", timeout: 300000 });
    const secret = opaque(), old = getCookie(c, cookieName);
    if (old) { try { challenges.take(`login:${sha256(old)}`, rp.origin, rp.rpID); } catch { } }
    challenges.put(`login:${sha256(secret)}`, { ...rp, challenge: options.challenge,
      ...(pending && user ? { sessionId: pending.id, userId: user.id, passwordHash: user.password_hash } : {}) });
    setCookie(c, cookieName, secret, { path: cookiePath, httpOnly: true, sameSite: "Strict", secure: rp.origin.startsWith("https:"), maxAge: 300 });
    return c.json(PasskeyLoginOptionsSchema.parse(JSON.parse(JSON.stringify(options)) as unknown));
  });
  app.post("/api/v1/auth/passkeys/login/verify", rate("login"), middleware.anonymousCsrf, async (c) => {
    const rp = party(c), secret = getCookie(c, cookieName) ?? "";
    deleteCookie(c, cookieName, { path: cookiePath, httpOnly: true, sameSite: "Strict", secure: rp.origin.startsWith("https:") });
    const challenge = challenges.take(`login:${sha256(secret)}`, rp.origin, rp.rpID);
    const response = input(Assertion, await body(c, PasskeyLoginResponseSchema)); checkCredential(response);
    const row = store.byCredential(response.id), user = row ? users.get(row.user_id) : undefined;
    if (!row || !user || user.is_disabled || (challenge.userId !== undefined && challenge.userId !== user.id) ||
      response.response.userHandle !== handleFor(user.id).toString("base64url")) throw invalidCredentials();
    let result;
    try { result = await verifyAuthenticationResponse({ response: response as AuthenticationResponseJSON,
      expectedChallenge: challenge.challenge, expectedOrigin: rp.origin, expectedRPID: rp.rpID, requireUserVerification: true,
      credential: { id: row.credential_id, publicKey: new Uint8Array(Buffer.from(row.public_key, "base64url")), counter: row.counter } }); }
    catch { throw invalidCredentials(); }
    if (!result.verified) throw invalidCredentials();
    const created = transaction(db, () => {
      party(c); const current = users.required(user.id), credential = store.byCredential(row.credential_id);
      if (current.is_disabled || !constantEqual(current.password_hash, user.password_hash) || !credential ||
        credential.public_key !== row.public_key || credential.counter !== row.counter ||
        ((credential.counter !== 0 || result.authenticationInfo.newCounter !== 0) && result.authenticationInfo.newCounter <= credential.counter)) throw invalidCredentials();
      if (challenge.sessionId) {
        const pending = sessions.challenge(challenge.sessionId);
        if (!pending || pending.user_id !== current.id || !current.totp_enabled ||
          !constantEqual(current.password_hash, challenge.passwordHash ?? "")) throw invalidCredentials();
        sessions.consumeChallenge(challenge.sessionId);
      } else if (!settings().passkeyLogin) throw forbidden();
      const ip = requestIp(c);
      if (lockout.isLocked(current.email, ip)) throw invalidCredentials();
      db.execute("UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?", [result.authenticationInfo.newCounter, iso(now()), row.id]);
      db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", [iso(now()), current.id]);
      const old = getCookie(c, "npc_session"); if (old) sessions.revokeSecret(old);
      const session = sessions.create(current.id, { ip, userAgent: c.req.header("User-Agent") ?? "" });
      lockout.record(current.email, ip, true, "success"); record(c, "login", current, row.id);
      recordSuccessfulLogin(deps, audit, current, requestMeta(c), "Signed in with passkey");
      return { ...session, user: users.required(current.id) };
    });
    setCookie(c, "npc_session", created.secret, { path: "/", httpOnly: true, sameSite: "Strict", secure: rp.origin.startsWith("https:"),
      maxAge: Math.floor((Date.parse(created.row.expires_at) - now()) / 1000) });
    return c.json(SessionInfoSchema.parse({ user: publicUser(created.user), csrfToken: created.row.csrf_token,
      expiresAt: created.row.expires_at, totpEnabled: created.user.totp_enabled === 1, language: sessionLanguage(db) }));
  });
  app.get("/api/v1/auth/passkeys", guard("viewer"), async (c) => {
    await noBody(c); return c.json(PasskeysSchema.parse(store.list(personal(c).user.id).map(publicPasskey)));
  });
  app.patch("/api/v1/auth/passkeys/:id", guard("viewer"), rate("manage", true), async (c) => {
    const { id } = input(IdParamsSchema, c.req.param()), data = await body(c, PasskeyRenameSchema);
    const item = transaction(db, () => {
      const { user } = personal(c); store.personal(id, user.id);
      db.execute("UPDATE passkeys SET name = ? WHERE id = ?", [data.name, id]); record(c, "rename", user, id);
      return publicPasskey(store.personal(id, user.id));
    }); return c.json(item);
  });
  app.delete("/api/v1/auth/passkeys/:id", guard("viewer"), rate("manage", true), async (c) => {
    await noBody(c); const { id } = input(IdParamsSchema, c.req.param());
    transaction(db, () => { const { user } = personal(c); store.personal(id, user.id);
      db.execute("DELETE FROM passkeys WHERE id = ?", [id]); record(c, "delete", user, id); });
    return c.body(null, 204);
  });
}
