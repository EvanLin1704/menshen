import { afterEach, describe, expect, test } from "bun:test";
import { LoginResponseSchema, PasskeyLoginOptionsSchema, PasskeyRegistrationOptionsSchema, PasskeySchema, PasskeysSchema, SessionInfoSchema, z } from "@npc/shared";
import { fixture, parseJson, TEST_PASSWORD } from "../test-fixture";
import sql from "../../../migrations/0007_passkeys.sql" with { type: "text" };
import securitySql from "../../../migrations/0006_security.sql" with { type: "text" };
import { migrateCore } from "../../main";
import { assertion, credentialId, registration } from "./test-vectors";

const fxs: ReturnType<typeof fixture>[] = [];
afterEach(() => { for (const f of fxs.splice(0)) f.cleanup(); });
function setupFixture(seedSecurityDefaults = true) {
  const f = fixture(); fxs.push(f);
  f.db.migrate([{ name: "0007_passkeys.sql", sql }]);
  if (seedSecurityDefaults) f.db.execute(securitySql.slice(securitySql.indexOf("INSERT INTO settings")));
  return f;
}
type F = ReturnType<typeof setupFixture>;
const challengeOf = (value: unknown) => z.object({ challenge: z.string() }).parse(value).challenge;
async function enroll(f: F) {
  const auth = await f.setup();
  const optionsResponse = await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, auth.headers);
  expect(optionsResponse.status).toBe(200);
  const options = PasskeyRegistrationOptionsSchema.parse(await parseJson(optionsResponse));
  const response = await f.request('/api/v1/auth/passkeys/register/verify', 'POST', registration(challengeOf(options)), auth.headers);
  expect(response.status).toBe(201);
  const item = PasskeySchema.parse(await parseJson(response));
  const handle = z.object({ user: z.object({ id: z.string() }) }).parse(options).user.id;
  return { ...auth, item, handle, options };
}
async function loginOptions(f: F, headers: Record<string, string> = {}) {
  const response = await f.request('/api/v1/auth/passkeys/login/options', 'POST', undefined, headers);
  expect(response.status).toBe(200);
  const value = PasskeyLoginOptionsSchema.parse(await parseJson(response));
  const cookie = response.headers.getSetCookie().find(c => c.startsWith('npc_passkey_login='))?.split(';')[0] ?? '';
  expect(cookie).toStartWith('npc_passkey_login=');
  return { value, cookie, headers: { Cookie: cookie }, challenge: challengeOf(value) };
}
describe('passkeys with real WebAuthn verification', () => {
  test('core migrations 0006–0008 are named and idempotent, constraints and cascade work', async () => {
    const f = setupFixture(false); const { session } = await f.setup();
    migrateCore(f.db); migrateCore(f.db);
    expect(f.db.query("SELECT name FROM schema_migrations WHERE name = '0007_passkeys.sql'")).toHaveLength(1);
    expect(f.db.query("SELECT name FROM schema_migrations WHERE name = '0006_security.sql'")).toHaveLength(1);
    expect(f.db.query<{ name: string }>("PRAGMA index_list(passkeys)").map(row => row.name)).toContain('passkeys_user_id_idx');
    const insert = (counter: number) => f.db.execute("INSERT INTO passkeys (user_id, credential_id, public_key, counter, transports, name, created_at) VALUES (?, 'id', 'key', ?, '[]', 'test', ?)", [session.user.id, counter, new Date(f.now()).toISOString()]);
    expect(() => insert(-1)).toThrow(); insert(0); expect(() => insert(0)).toThrow();
    f.db.execute('DELETE FROM users WHERE id = ?', [session.user.id]); expect(f.db.query('SELECT * FROM passkeys')).toEqual([]);
  });
  test('registration, personal list/rename/delete, discoverable login, rotation, audit redaction', async () => {
    const f = setupFixture(), auth = await enroll(f);
    expect(auth.item.transports).toEqual(['internal']);
    expect(PasskeysSchema.parse(await parseJson(await f.request('/api/v1/auth/passkeys', 'GET', undefined, auth.headers)))).toEqual([auth.item]);
    const renamed = await f.request(`/api/v1/auth/passkeys/${auth.item.id}`, 'PATCH', { name: 'Laptop key' }, auth.headers);
    expect(PasskeySchema.parse(await parseJson(renamed)).name).toBe('Laptop key');
    const options = await loginOptions(f); expect(options.value.allowCredentials).toBeUndefined();
    expect(options.value.userVerification).toBe('required');
    const response = await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(options.challenge, auth.handle),
      { Cookie: `${options.cookie}; ${auth.cookie}`, 'X-CSRF-Token': auth.session.csrfToken });
    expect(response.status).toBe(200); const session = SessionInfoSchema.parse(await parseJson(response));
    expect(session.language).toBe('zh-TW');
    expect(session.user.id).toBe(auth.session.user.id); expect(f.sessions.resolve(auth.cookie.split('=')[1] ?? '')).toBeUndefined();
    expect(response.headers.getSetCookie().find(c => c.startsWith('npc_session='))).toContain('HttpOnly');
    const newCookie = response.headers.getSetCookie().find(c => c.startsWith('npc_session='))?.split(';')[0] ?? '';
    const headers = { Cookie: newCookie, 'X-CSRF-Token': session.csrfToken };
    const stored = f.db.query<{ counter: number; last_used_at: string }>('SELECT counter, last_used_at FROM passkeys')[0];
    expect(stored?.counter).toBe(1); expect(stored?.last_used_at).toBe(new Date(f.now()).toISOString());
    expect((await f.request(`/api/v1/auth/passkeys/${auth.item.id}`, 'DELETE', undefined, headers)).status).toBe(204);
    const audits = f.db.query<{ action: string; diff: string | null }>("SELECT action, diff FROM audit_log WHERE action LIKE 'security.passkeys.%'");
    expect(audits.map(a => a.action)).toEqual(['security.passkeys.register', 'security.passkeys.rename', 'security.passkeys.login', 'security.passkeys.delete']);
    expect(JSON.stringify(audits)).not.toContain(credentialId);
    const next = await loginOptions(f);
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(next.challenge, auth.handle, { counter: 2 }), next.headers)).status).toBe(401);
  });
  test.each(['challenge', 'origin', 'rp', 'uv', 'signature', 'user', 'crossOrigin'] as const)('rejects invalid assertion %s and consumes the challenge', async kind => {
    const f = setupFixture(), auth = await enroll(f), options = await loginOptions(f);
    const vector = assertion(kind === 'challenge' ? 'incorrect' : options.challenge, kind === 'user' ? 'other' : auth.handle, {
      ...(kind === 'origin' ? { origin: 'https://evil.test' } : {}), ...(kind === 'rp' ? { rpID: 'evil.test' } : {}),
      ...(kind === 'uv' ? { flags: 1 } : {}), ...(kind === 'crossOrigin' ? { crossOrigin: true } : {}),
    });
    if (kind === 'signature') vector.response.signature = Buffer.alloc(64, 1).toString('base64url');
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', vector, options.headers)).status).toBe(401);
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(options.challenge, auth.handle), options.headers)).status).toBe(401);
  });
  test('one-use cookie binding, expiry and counter replay (including supported zero counters)', async () => {
    const f = setupFixture(), auth = await enroll(f), first = await loginOptions(f), other = await loginOptions(f);
    const verify = (challenge: string, cookie: string, counter: number) => f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(challenge, auth.handle, { counter }), { Cookie: cookie });
    expect((await verify(first.challenge, other.cookie, 1)).status).toBe(401);
    expect((await verify(first.challenge, first.cookie, 0)).status).toBe(200);
    expect((await verify(first.challenge, first.cookie, 0)).status).toBe(401);
    const zero = await loginOptions(f); expect((await verify(zero.challenge, zero.cookie, 0)).status).toBe(200);
    const increment = await loginOptions(f); expect((await verify(increment.challenge, increment.cookie, 2)).status).toBe(200);
    f.advance(60000);
    const replay = await loginOptions(f); expect((await verify(replay.challenge, replay.cookie, 2)).status).toBe(401);
    const expired = await loginOptions(f); f.advance(300000);
    expect((await verify(expired.challenge, expired.cookie, 3)).status).toBe(401);
  });
  test('registration binds session, expiry, UV and origin; failure and replacement are one-use', async () => {
    const f = setupFixture(), auth = await f.setup();
    const options = async () => challengeOf(await parseJson(await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, auth.headers)));
    const verify = (challenge: string, headers = auth.headers, origin = 'http://localhost', flags = 0x45) => f.request('/api/v1/auth/passkeys/register/verify', 'POST', registration(challenge, origin, 'localhost', flags), headers);
    const first = await options(); expect((await verify(first, f.headers(auth.session.user.id))).status).toBe(401);
    const second = await options(); expect((await verify(first)).status).toBe(401); expect((await verify(second)).status).toBe(401);
    const third = await options(); expect((await verify(third, auth.headers, 'https://evil.test')).status).toBe(401);
    const fourth = await options(); expect((await verify(fourth, auth.headers, 'http://localhost', 0x41)).status).toBe(401);
    const fifth = await options(); f.advance(300000); expect((await verify(fifth)).status).toBe(401);
  });
  test('setting disables password replacement, while a bound password challenge permits passkey second factor', async () => {
    const f = setupFixture(), auth = await enroll(f);
    f.db.execute("UPDATE settings SET value = 'false' WHERE key = 'security.passkey_login'");
    expect((await f.request('/api/v1/auth/passkeys/login/options', 'POST')).status).toBe(403);
    f.db.execute('UPDATE users SET totp_enabled = 1 WHERE id = ?', [auth.session.user.id]);
    const password = await f.request('/api/v1/auth/login', 'POST', { email: 'admin@example.com', password: TEST_PASSWORD });
    const result = LoginResponseSchema.parse(await parseJson(password)); if (result.kind !== 'totp') throw new Error('Expected TOTP');
    const options = await loginOptions(f, { 'X-NPC-Login-Challenge': result.challengeId });
    f.db.execute("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('general.language', '\"en\"', ?)", [new Date(f.now()).toISOString()]);
    const verified = await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(options.challenge, auth.handle), options.headers);
    expect(verified.status).toBe(200); const session = SessionInfoSchema.parse(await parseJson(verified));
    expect(session.totpEnabled).toBe(true); expect(session.language).toBe('en');
    expect(f.sessions.challenge(result.challengeId)).toBeUndefined();
    const cookie = verified.headers.getSetCookie().find(c => c.startsWith('npc_session='))?.split(';')[0] ?? '';
    expect((await f.request('/api/v1/session', 'GET', undefined, { Cookie: cookie })).status).toBe(200);
  });
  test('disabled users, revoked sessions, other owners and API tokens cannot manage credentials', async () => {
    const f = setupFixture(), auth = await enroll(f), viewer = f.seed('viewer');
    for (const method of ['PATCH', 'DELETE']) {
      expect((await f.request(`/api/v1/auth/passkeys/${auth.item.id}`, method, method === 'PATCH' ? { name: 'stolen' } : undefined, f.headers(viewer.id))).status).toBe(404);
    }
    const token = await f.request('/api/v1/api-tokens', 'POST', { name: 'test', scopes: ['read', 'write'], expiresAt: new Date(f.now() + 86400000).toISOString() }, auth.headers);
    const bearer = z.object({ token: z.string() }).parse(await parseJson(token)).token;
    expect((await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, { Authorization: `Bearer ${bearer}` })).status).toBe(403);
    const pending = f.sessions.create(auth.session.user.id, { ip: '192.0.2.1' }, true);
    expect((await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, { Cookie: `npc_session=${pending.secret}`, 'X-CSRF-Token': pending.row.csrf_token })).status).toBe(401);
    const options = await loginOptions(f); f.db.execute('UPDATE users SET is_disabled = 1 WHERE id = ?', [auth.session.user.id]);
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(options.challenge, auth.handle), options.headers)).status).toBe(401);
  });
  test('CSRF, Fetch Metadata, malformed JSON/query/body bounds and anonymous rate limits', async () => {
    const f = setupFixture(), auth = await enroll(f);
    expect((await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, { Cookie: auth.cookie })).status).toBe(403);
    expect((await f.request('/api/v1/auth/passkeys/login/options', 'POST', undefined, { 'Sec-Fetch-Site': 'cross-site' })).status).toBe(403);
    expect((await f.request('/api/v1/auth/passkeys/login/options?bad=1', 'POST')).status).toBe(400);
    expect((await f.request('/api/v1/auth/passkeys/login/options', 'POST', {})).status).toBe(400);
    for (let i = 0; i < 10; i++) await f.request('/api/v1/auth/passkeys/login/options', 'POST', undefined, {}, '192.0.2.9');
    const limited = await f.request('/api/v1/auth/passkeys/login/options', 'POST', undefined, {}, '192.0.2.9');
    expect(limited.status).toBe(429); expect(limited.headers.has('Retry-After')).toBe(true);
  });
});

describe('request-derived RP and origin rules', () => {
  test('direct HTTPS keeps its external port, refuses unknown Origin and untrusted forwarded scheme', async () => {
    const f = setupFixture(); await f.setup();
    const url = 'https://admin.test:18443/api/v1/auth/passkeys/login/options';
    const direct = await f.request(url, 'POST', undefined, { Origin: 'https://admin.test:18443', Host: 'admin.test:18443' });
    expect(direct.status).toBe(200); expect(PasskeyLoginOptionsSchema.parse(await parseJson(direct)).rpId).toBe('admin.test');
    expect(direct.headers.get('Set-Cookie')).toContain('Secure');
    expect((await f.request(url, 'POST', undefined, { Origin: 'https://evil.test' })).status).toBe(403);
    const untrusted = 'http://admin.test/api/v1/auth/passkeys/login/options';
    expect((await f.request(untrusted, 'POST', undefined, { 'X-Forwarded-Proto': 'https' })).status).toBe(403);
    expect((await f.request(url, 'POST', undefined, { Host: 'user@evil.test' })).status).toBe(403);
    expect((await f.request('https://admin.test/api/v1/auth/passkeys/login/options', 'POST', undefined, { Host: 'admin.test:443' })).status).toBe(200);
  });
  test('only an enabled configured admin host and loopback peer may use forwarded HTTPS', async () => {
    const f = setupFixture(); await f.setup();
    const admin = { enabled: true, domainName: 'admin.test', certificateId: 1, allowCidrs: [], clientCaCertificateId: null, http3: false };
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.admin_host'", [JSON.stringify(admin)]);
    const url = 'http://admin.test:18443/api/v1/auth/passkeys/login/options';
    const headers = { Host: 'admin.test:18443', Origin: 'https://admin.test:18443', 'X-Forwarded-Proto': 'https' };
    const allowed = await f.request(url, 'POST', undefined, headers, '127.0.0.1'); expect(allowed.status).toBe(200);
    expect(allowed.headers.get('Set-Cookie')).toContain('Secure');
    expect((await f.request(url, 'POST', undefined, headers, '::1')).status).toBe(200);
    expect((await f.request(url, 'POST', undefined, headers)).status).toBe(403);
    expect((await f.request('http://other.test/api/v1/auth/passkeys/login/options', 'POST', undefined, { 'X-Forwarded-Proto': 'https' }, '127.0.0.1')).status).toBe(403);
    admin.enabled = false; f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.admin_host'", [JSON.stringify(admin)]);
    expect((await f.request(url, 'POST', undefined, headers, '127.0.0.1')).status).toBe(403);
    expect((await f.request('/api/v1/auth/passkeys/login/options', 'POST', undefined, { 'X-Forwarded-Proto': 'https' }, '127.0.0.1')).headers.get('Set-Cookie')).not.toContain('Secure');
  });
});

describe('passkey lifecycle guards', () => {
  test('duplicate credentials, registration cap, revoked sessions and concurrent replay cannot create extra sessions', async () => {
    const f = setupFixture(), auth = await enroll(f);
    const optionsResponse = await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, auth.headers);
    const options = PasskeyRegistrationOptionsSchema.parse(await parseJson(optionsResponse));
    expect(options.excludeCredentials).toEqual([{ id: credentialId, transports: ['internal'], type: 'public-key' }]);
    const duplicate = await f.request('/api/v1/auth/passkeys/register/verify', 'POST', registration(challengeOf(options)), auth.headers);
    expect(duplicate.status).toBe(409);
    const login = await loginOptions(f), vector = assertion(login.challenge, auth.handle);
    const outcomes = await Promise.all([f.request('/api/v1/auth/passkeys/login/verify', 'POST', vector, login.headers), f.request('/api/v1/auth/passkeys/login/verify', 'POST', vector, login.headers)]);
    expect(outcomes.map(r => r.status).sort()).toEqual([200, 401]);
    f.db.execute('INSERT INTO passkeys (user_id, credential_id, public_key, counter, transports, name, created_at) SELECT user_id, credential_id || ?, public_key, counter, transports, name, created_at FROM passkeys WHERE id = ?', ['duplicate', auth.item.id]);
    for (let i = 0; i < 98; i++) f.db.execute('INSERT INTO passkeys (user_id, credential_id, public_key, counter, transports, name, created_at) SELECT user_id, credential_id || ?, public_key, counter, transports, name, created_at FROM passkeys WHERE id = ?', [String(i), auth.item.id]);
    expect((await f.request('/api/v1/auth/passkeys/register/options', 'POST', undefined, auth.headers)).status).toBe(409);
    const id = f.sessions.resolve(auth.cookie.split('=')[1] ?? '')?.id; if (!id) throw new Error('Missing session'); f.sessions.revoke(id);
    expect((await f.request('/api/v1/auth/passkeys', 'GET', undefined, auth.headers)).status).toBe(401);
  });
  test('a pending password challenge cannot authenticate a different user, expire, or bypass a changed setting', async () => {
    const f = setupFixture(), auth = await enroll(f), other = f.seed('viewer');
    f.db.execute('UPDATE users SET totp_enabled = 1 WHERE id = ?', [other.id]);
    const pending = f.sessions.create(other.id, { ip: '192.0.2.1' }, true);
    const options = await loginOptions(f, { 'X-NPC-Login-Challenge': pending.row.id });
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(options.challenge, auth.handle), options.headers)).status).toBe(401);
    const replacement = await loginOptions(f);
    f.db.execute("UPDATE settings SET value = 'false' WHERE key = 'security.passkey_login'");
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(replacement.challenge, auth.handle), replacement.headers)).status).toBe(403);
    const expired = await loginOptions(f, { 'X-NPC-Login-Challenge': pending.row.id }); f.advance(300000);
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', assertion(expired.challenge, auth.handle), expired.headers)).status).toBe(401);
  });
  test('invalid credential input, oversized bodies and invalid rename inputs stay bounded', async () => {
    const f = setupFixture(), auth = await enroll(f), options = await loginOptions(f);
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', { id: 'a'.repeat(17000) }, options.headers)).status).toBe(400);
    expect((await f.request(`/api/v1/auth/passkeys/${auth.item.id}`, 'PATCH', { name: '', userId: 2 }, auth.headers)).status).toBe(400);
    expect((await f.request('/api/v1/auth/passkeys?unknown=1', 'GET', undefined, auth.headers)).status).toBe(400);
    const bad = await loginOptions(f), vector = assertion(bad.challenge, auth.handle); vector.rawId = 'bad';
    expect((await f.request('/api/v1/auth/passkeys/login/verify', 'POST', vector, bad.headers)).status).toBe(401);
  });
});
