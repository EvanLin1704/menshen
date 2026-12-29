import { afterEach, expect, test } from "bun:test";
import { ApiTokenCreatedSchema, LoginResponseSchema, SessionInfoSchema, TotpConfirmResponseSchema, TotpEnrollResponseSchema } from "@npc/shared";
import type { Language } from "@npc/shared";
import { codeAt, fixture, parseJson, TEST_PASSWORD } from "./test-fixture";

const fixtures: ReturnType<typeof fixture>[] = [];
afterEach(() => { for (const f of fixtures.splice(0)) f.cleanup(); });
function create() { const f = fixture(); fixtures.push(f); return f; }
function setLanguage(f: ReturnType<typeof fixture>, language: Language) {
  f.db.execute("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('general.language', ?, ?)", [JSON.stringify(language), new Date(f.now()).toISOString()]);
}

test("setup/password sessions include the current language and session contracts require a supported language", async () => {
  const f = create(), { session, headers } = await f.setup(); expect(session.language).toBe("zh-TW");
  expect(SessionInfoSchema.safeParse({ ...session, language: undefined }).success).toBe(false);
  expect(SessionInfoSchema.safeParse({ ...session, language: "fr" }).success).toBe(false);
  setLanguage(f, "en");
  const login = LoginResponseSchema.parse(await parseJson(await f.request("/api/v1/auth/login", "POST", { email: session.user.email, password: TEST_PASSWORD })));
  expect(login.kind).toBe("session"); if (login.kind === "session") expect(login.session.language).toBe("en");
  expect(SessionInfoSchema.parse(await parseJson(await f.request("/api/v1/session", "GET", undefined, headers))).language).toBe("en");
  setLanguage(f, "zh-TW");
  expect(SessionInfoSchema.parse(await parseJson(await f.request("/api/v1/session", "GET", undefined, headers))).language).toBe("zh-TW");
});

test("the language used during setup becomes the server language; an unknown one is rejected and creates nothing", async () => {
  for (const language of ["ja", "en", "zh-TW"] as const) {
    const f = create(), account = { email: "first@example.com", name: "First", password: TEST_PASSWORD };
    expect((await f.request("/api/v1/setup", "POST", { ...account, language: "fr" })).status).toBe(400);
    expect(f.db.query("SELECT id FROM users")).toEqual([]);
    const response = await f.request("/api/v1/setup", "POST", { ...account, language }); expect(response.status).toBe(201);
    expect(SessionInfoSchema.parse(await parseJson(response)).language).toBe(language);
    expect(f.db.query("SELECT value FROM settings WHERE key = 'general.language'")).toEqual([{ value: JSON.stringify(language) }]);
  }
});

test("every role receives the live language with cookie and bearer authentication", async () => {
  const f = create(); await f.setup(); setLanguage(f, "en");
  for (const role of ["admin", "operator", "viewer"] as const) {
    const user = role === "admin" ? f.users.required(1) : f.seed(role);
    const headers = f.headers(user.id);
    const response = await f.request("/api/v1/session", "GET", undefined, headers);
    const session = SessionInfoSchema.parse(await parseJson(response)); expect(session.user.role).toBe(role); expect(session.language).toBe("en");
    const token = ApiTokenCreatedSchema.parse(await parseJson(await f.request("/api/v1/api-tokens", "POST", {
      name: "Language test", scopes: ["read"], expiresAt: new Date(f.now() + 86400000).toISOString(),
    }, headers)));
    const bearer = SessionInfoSchema.parse(await parseJson(await f.request("/api/v1/session", "GET", undefined, { Authorization: `Bearer ${token.token}` })));
    expect(bearer.language).toBe("en"); expect(bearer.user.role).toBe(role); expect(bearer.csrfToken).toBe("bearer");
  }
});

test("TOTP and recovery-code completion read the language at completion rather than at challenge creation", async () => {
  const f = create(), { headers } = await f.setup();
  const enrollment = TotpEnrollResponseSchema.parse(await parseJson(await f.request("/api/v1/auth/totp/enroll", "POST", undefined, headers)));
  const confirmation = TotpConfirmResponseSchema.parse(await parseJson(await f.request("/api/v1/auth/totp/confirm", "POST", { code: codeAt(enrollment.secret, f.now()) }, headers)));
  for (const recovery of [false, true]) {
    f.advance(30000);
    const challenge = LoginResponseSchema.parse(await parseJson(await f.request("/api/v1/auth/login", "POST", { email: "admin@example.com", password: TEST_PASSWORD })));
    if (challenge.kind !== "totp") throw new Error("Expected TOTP challenge");
    const language = recovery ? "zh-TW" : "en"; setLanguage(f, language);
    const verified = await f.request("/api/v1/auth/totp", "POST", { challengeId: challenge.challengeId,
      ...(recovery ? { recoveryCode: confirmation.recoveryCodes[0] } : { code: codeAt(enrollment.secret, f.now()) }),
    });
    expect(verified.status).toBe(200); expect(SessionInfoSchema.parse(await parseJson(verified)).language).toBe(language);
  }
});
