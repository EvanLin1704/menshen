import { describe, expect, setSystemTime, test } from "bun:test";
import * as contract from "./index";
import type { z } from "./index";

const timestamp = "2026-10-29T12:00:00.000Z";
const metadata = { id: 1, ownerUserId: 1, createdAt: timestamp, updatedAt: timestamp };
const user: contract.User = {
  id: 1, email: "admin@example.com", name: "Admin", role: "admin", isDisabled: false,
  totpEnabled: false, totpConfirmedAt: null, lastLoginAt: null, createdAt: timestamp, updatedAt: timestamp,
};
const session = { user, csrfToken: "csrf-example", expiresAt: timestamp, totpEnabled: false, language: "zh-TW" };
const locationInput = { path: "/api", forwardScheme: "http", forwardHost: "::1", forwardPort: 8080, advancedConfig: "" };
const location = { ...locationInput, id: 1, proxyHostId: 1, position: 0 };
const tls = { certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false };
const proxyInput = contract.ProxyHostInputSchema.parse({
  domainNames: ["a.example.com"], forwardScheme: "http", forwardHost: "upstream", forwardPort: 8080,
  ...tls, allowWebsocketUpgrade: true, blockExploits: true, cachingEnabled: false,
  accessListId: null, advancedConfig: "", enabled: true, locations: [locationInput],
});
const proxy = { ...proxyInput, ...metadata, locations: [location] };
const redirectInput = contract.RedirectionHostInputSchema.parse({
  domainNames: ["redirect.example.com"], forwardScheme: "auto", forwardDomainName: "example.com",
  forwardHttpCode: 301, preservePath: true, ...tls, blockExploits: false, advancedConfig: "", enabled: true,
});
const deadInput = contract.DeadHostInputSchema.parse({ domainNames: ["dead.example.com"], ...tls, advancedConfig: "", enabled: true });
const streamInput = contract.StreamInputSchema.parse({ incomingPort: 1234, forwardingHost: "2001:db8::1", forwardingPort: 1235, tcpForwarding: true, udpForwarding: false, enabled: true });
const accessInput = {
  name: "Office", satisfyAny: true, passAuth: false,
  auth: [{ username: "user", password: "long-password" }],
  clients: [{ address: "2001:db8::/64", directive: "allow" }],
};
const access = { ...accessInput, ...metadata, auth: [{ username: "user" }] };
const settings = { logs: { enabled: true, retentionDays: 7, maxTotalMiB: 1024 }, general: { language: "zh-TW" },
  updates: { checkEveryHours: 6, githubToken: false, nvdApiKey: false, manifestUrl: null,
    autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: true }, hubHour: 4 },
  notifications: { defaultThreshold: "high", wafDigest: true, loginAnomalies: true }, mcp: { enabled: false },
  nginx: { defaultSite: { mode: "close_444" }, publicHttpsPort: 443 },
  acme: { email: null, directoryUrl: "https://acme-v02.api.letsencrypt.org/directory", caBundlePath: null, profile: null, keyType: "ec256", tosAcceptedAt: null },
  security: {
    paranoiaLevel: 1, appsecFailureAction: "passthrough", appsecBodyLimitBytes: 1048576, captcha: null,
    communityBlocklist: false, proxyProtocolIn: false, privacyLogging: false, passkeyLogin: true,
    trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null },
    adminHost: { enabled: false, domainName: null, certificateId: null, allowCidrs: [], clientCaCertificateId: null, http3: false },
    geoip: { enabled: false, source: "dbip-lite", edition: null, updatedAt: null },
    hub: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null },
  },
};
const apply = { generationId: 1, status: "applied" };

test("P3 settings responses require both sections and never expose token values", () => {
  for (const section of ["updates", "notifications"]) {
    expect(contract.SettingsSchema.safeParse({ ...settings, [section]: undefined }).success).toBe(false);
  }
  for (const key of ["githubTokenValue", "nvdApiKeyValue", "githubTokenEnc", "nvdApiKeyEnc"]) {
    const item = { ...settings, updates: { ...settings.updates, [key]: "must-never-echo" } };
    expect(contract.SettingsSchema.safeParse(item).success).toBe(false);
    expect(contract.SettingsMutationResponseSchema.safeParse({ item, apply }).success).toBe(false);
  }
  expect(contract.SettingsPatchSchema.parse({ updates: { githubTokenValue: null }, notifications: { wafDigest: false } }))
    .toEqual({ updates: { githubTokenValue: null }, notifications: { wafDigest: false } });
});

const generation = {
  id: 1, createdAt: timestamp, trigger: "proxy.create", actorType: "user", actorId: 1,
  hash: "a".repeat(64), status: "applied", nginxTestOutput: "test is successful", error: null,
};
const certificate = {
  ...metadata, name: "Certificate", provider: "acme", kind: "server", challenge: "http-01", dnsCredentialId: null,
  domainNames: ["a.example.com"], keyType: "ec256", status: "pending", notBefore: null, notAfter: null,
  issuer: null, serial: null, fingerprintSha256: null, lastError: null, lastAttemptAt: null,
  nextRenewalCheckAt: null, renewedAt: null,
};
const certificatePem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
const privateKeyPem = "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n";
const acmeRequest = { provider: "acme", name: "ACME", challenge: "http-01", domainNames: ["a.example.com"] };
const customRequest = { provider: "custom", name: "Custom", certificatePem, privateKeyPem, chainPem: certificatePem };
const dns = { ...metadata, name: "Cloudflare", provider: "cloudflare" };
const token = { id: 1, name: "Automation", prefix: "npc_Abc12345", scopes: ["read"], expiresAt: timestamp, lastUsedAt: null, createdAt: timestamp };
const audit = {
  id: 1, ts: timestamp, actorType: "user", actorId: 1, actorLabel: "admin@example.com", action: "proxy.create",
  objectType: "proxy_host", objectId: 1, summary: "Created proxy", diff: { enabled: [false, true] }, ip: "::1", requestId: "request-1",
};

const roundTrips: { name: string; schema: z.ZodType; value: unknown }[] = [
  { name: "User", schema: contract.UserSchema, value: user },
  { name: "UserCreate", schema: contract.UserCreateSchema, value: { email: user.email, name: user.name, role: user.role, password: "long-password", isDisabled: false } },
  { name: "UserUpdate", schema: contract.UserUpdateSchema, value: { isDisabled: true } },
  { name: "SetupStatus", schema: contract.SetupStatusSchema, value: { required: true } },
  { name: "SetupRequest", schema: contract.SetupRequestSchema, value: { email: user.email, name: user.name, password: "long-password" } },
  { name: "LoginRequest", schema: contract.LoginRequestSchema, value: { email: user.email, password: "long-password" } },
  { name: "SessionInfo", schema: contract.SessionInfoSchema, value: session },
  { name: "Session login", schema: contract.LoginResponseSchema, value: { kind: "session", session } },
  { name: "TOTP login", schema: contract.LoginResponseSchema, value: { kind: "totp", challengeId: "challenge" } },
  { name: "TOTP verification", schema: contract.TotpVerifyRequestSchema, value: { challengeId: "challenge", code: "123456" } },
  { name: "Recovery verification", schema: contract.TotpVerifyRequestSchema, value: { challengeId: "challenge", recoveryCode: "ABCD-EF23" } },
  { name: "PasswordChange", schema: contract.PasswordChangeSchema, value: { currentPassword: "long-password", newPassword: "new-long-password" } },
  { name: "TOTP enrollment", schema: contract.TotpEnrollResponseSchema, value: { secret: "A".repeat(32), otpauthUrl: "otpauth://totp/npc:admin?secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&issuer=npc" } },
  { name: "TOTP confirm", schema: contract.TotpConfirmSchema, value: { code: "123456" } },
  { name: "Recovery codes", schema: contract.TotpConfirmResponseSchema, value: { recoveryCodes: Array.from({ length: 10 }, (_, i) => `ABC${String.fromCharCode(65 + i)}-EF23`) } },
  { name: "TOTP disable", schema: contract.TotpDisableSchema, value: { password: "long-password", code: "123456" } },
  { name: "ApiToken", schema: contract.ApiTokenSchema, value: token },
  { name: "ApiTokenCreated", schema: contract.ApiTokenCreatedSchema, value: { ...token, token: `npc_${"a".repeat(40)}` } },
  { name: "AuditEntry", schema: contract.AuditEntrySchema, value: audit },
  { name: "AuditQuery", schema: contract.AuditQuerySchema, value: { page: 1, perPage: 50, actor: "admin@example.com", objectType: "proxy_host", action: "proxy.create", from: timestamp, to: timestamp } },
  { name: "LocationInput", schema: contract.LocationInputSchema, value: locationInput },
  { name: "Location", schema: contract.LocationSchema, value: location },
  { name: "ProxyHostInput", schema: contract.ProxyHostInputSchema, value: proxyInput },
  { name: "ProxyHost", schema: contract.ProxyHostSchema, value: proxy },
  { name: "RedirectionHostInput", schema: contract.RedirectionHostInputSchema, value: redirectInput },
  { name: "RedirectionHost", schema: contract.RedirectionHostSchema, value: { ...redirectInput, ...metadata } },
  { name: "DeadHostInput", schema: contract.DeadHostInputSchema, value: deadInput },
  { name: "DeadHost", schema: contract.DeadHostSchema, value: { ...deadInput, ...metadata } },
  { name: "StreamInput", schema: contract.StreamInputSchema, value: streamInput },
  { name: "Stream", schema: contract.StreamSchema, value: { ...streamInput, ...metadata } },
  { name: "AccessListInput", schema: contract.AccessListInputSchema, value: accessInput },
  { name: "AccessList", schema: contract.AccessListSchema, value: access },
  { name: "Default site", schema: contract.DefaultSiteSettingSchema, value: { mode: "redirect", redirectUrl: "https://example.com/" } },
  { name: "Settings", schema: contract.SettingsSchema, value: settings },
  { name: "SettingsPatch", schema: contract.SettingsPatchSchema, value: { nginx: { publicHttpsPort: 18443 } } },
  { name: "NginxStatus", schema: contract.NginxStatusSchema, value: { running: true, pid: 12, restarts: 0, currentGeneration: 1, lastApply: apply, drift: { detected: false, files: [] } } },
  { name: "Generation", schema: contract.GenerationSchema, value: generation },
  { name: "RenderedFiles", schema: contract.RenderedFilesSchema, value: { files: [{ path: "http/proxy-1.conf", content: "server {}\n" }] } },
  { name: "Certificate", schema: contract.CertificateSchema, value: certificate },
  { name: "ACME request", schema: contract.CertificateRequestSchema, value: acmeRequest },
  { name: "DNS-01 request", schema: contract.CertificateRequestSchema, value: { ...acmeRequest, challenge: "dns-01", dnsCredentialId: 1, keyType: "rsa4096" } },
  { name: "Custom request", schema: contract.CertificateRequestSchema, value: customRequest },
  { name: "CertificateUpdate", schema: contract.CertificateUpdateSchema, value: { name: "Renamed" } },
  { name: "DnsCredential", schema: contract.DnsCredentialSchema, value: dns },
  { name: "DnsCredentialInput", schema: contract.DnsCredentialInputSchema, value: { name: "Cloudflare", provider: "cloudflare", apiToken: "secret-token" } },
  { name: "DnsCredentialTestResult", schema: contract.DnsCredentialTestResultSchema, value: { success: true, message: "Token verified" } },
  { name: "Public certificate download", schema: contract.CertificateDownloadSchema, value: certificatePem },
];

describe("contract JSON round trips", () => {
  for (const entry of roundTrips) {
    test(entry.name, () => {
      const wire: unknown = JSON.parse(JSON.stringify(entry.value));
      expect(entry.schema.parse(wire)).toEqual(entry.value);
    });
  }
});

test("all error codes and bounded validation details serialize", () => {
  const issues = contract.JsonValueSchema.parse(contract.Port.safeParse(0).error?.issues);
  for (const code of Object.values(contract.ApiErrorCode)) {
    const error = { error: { code, message: "Request rejected", details: issues } };
    expect(contract.ApiErrorSchema.parse(error)).toEqual(error);
  }
  expect(contract.ApiErrorSchema.safeParse({ error: { code: "other", message: "No" } }).success).toBe(false);
  expect(contract.JsonValueSchema.safeParse({ value: undefined }).success).toBe(false);
  expect(contract.JsonValueSchema.safeParse("a".repeat(65537)).success).toBe(false);
  expect(contract.JsonValueSchema.safeParse(Array(1001).fill(null)).success).toBe(false);
  expect(contract.JsonValueSchema.safeParse({ ["x".repeat(101)]: true }).success).toBe(false);
  let nested: contract.JsonValue = null;
  for (let depth = 0; depth < 8; depth++) nested = [nested];
  expect(contract.JsonValueSchema.safeParse(nested).success).toBe(true);
  expect(contract.JsonValueSchema.safeParse([nested]).success).toBe(false);
  expect(contract.JsonValueSchema.safeParse(Object.fromEntries(Array.from({ length: 1001 }, (_, index) => [String(index), null]))).success).toBe(false);
});

test("pagination defaults, numeric query strings and strict caps", () => {
  expect(contract.PageQuerySchema.parse({})).toEqual({ page: 1, perPage: 50 });
  expect(contract.PageQuerySchema.parse({ page: "2", perPage: "200" })).toEqual({ page: 2, perPage: 200 });
  for (const value of [0, -1, 1.5, null, true, "", " ", "1e2", "1.0", "1\n", [], "9007199254740992"]) {
    expect(contract.PageQuerySchema.safeParse({ page: value }).success).toBe(false);
  }
  expect(contract.PageQuerySchema.safeParse({ perPage: 201 }).success).toBe(false);
  expect(contract.PageQuerySchema.safeParse({ unknown: "x" }).success).toBe(false);
  expect(contract.IdParamsSchema.parse({ id: "1" })).toEqual({ id: 1 });
  expect(contract.IdParamsSchema.safeParse({ id: "0" }).success).toBe(false);
  const page = contract.pageSchema(contract.UserSchema);
  expect(page.parse({ items: [user], page: 1, perPage: 50, total: 1 }).items).toEqual([user]);
  expect(page.safeParse({ items: [user, user], page: 1, perPage: 1, total: 2 }).success).toBe(false);
  expect(page.safeParse({ items: [], page: 1, perPage: 201, total: 0 }).success).toBe(false);
});

test("apply envelopes represent success, rollback, failure, no change and deletion", () => {
  for (const status of ["applied", "rolled_back", "failed", "unchanged"] as const) {
    const result = { generationId: status === "unchanged" ? null : 1, status, error: "reason", nginxTestOutput: "nginx -t output" };
    expect(contract.mutationResponseSchema(contract.ProxyHostSchema).parse({ item: proxy, apply: result }).apply).toEqual(result);
    expect(contract.DeleteMutationResponseSchema.parse({ item: null, apply: result }).item).toBeNull();
  }
  expect(contract.ApplyResultSchema.safeParse({ generationId: 1, status: "superseded" }).success).toBe(false);
});

test("discriminated inputs reject mixtures and incomplete alternatives", () => {
  for (const value of [
    { kind: "session", session, challengeId: "challenge" },
    { kind: "totp", session, challengeId: "challenge" },
    { totpRequired: true, challengeId: "challenge" },
    { kind: "session" },
  ]) expect(contract.LoginResponseSchema.safeParse(value).success).toBe(false);
  for (const value of [
    { challengeId: "challenge", code: "123456", recoveryCode: "ABCD-EF23" },
    { challengeId: "challenge" },
    { code: "123456" },
  ]) expect(contract.TotpVerifyRequestSchema.safeParse(value).success).toBe(false);
  for (const value of [
    { ...acmeRequest, certificatePem, privateKeyPem },
    { ...customRequest, challenge: "http-01", domainNames: ["a.com"] },
    { ...acmeRequest, challenge: "dns-01" },
    { ...acmeRequest, dnsCredentialId: 1 },
    { ...customRequest, provider: "unknown" },
  ]) expect(contract.CertificateRequestSchema.safeParse(value).success).toBe(false);
  for (const value of [
    { mode: "redirect" }, { mode: "landing", redirectUrl: "https://a.com" }, { mode: "other" },
  ]) expect(contract.DefaultSiteSettingSchema.safeParse(value).success).toBe(false);
});

test("setup accepts only email, name and password", () => {
  const setup = { email: user.email, name: user.name, password: "a".repeat(10) };
  expect(contract.SetupRequestSchema.parse(setup)).toEqual(setup);
  expect(contract.SetupRequestSchema.safeParse({ ...setup, setupCode: "obsolete-code" }).success).toBe(false);
});

test("login and basic-auth passwords allow 10–128 characters; backup passphrases stay 12–128", () => {
  for (const length of [9, 10, 11, 12, 128, 129]) {
    const password = "a".repeat(length), valid = length >= 10 && length <= 128;
    expect(contract.LoginRequestSchema.safeParse({ email: user.email, password }).success).toBe(valid);
    expect(contract.AccessListInputSchema.safeParse({ ...accessInput, auth: [{ username: "user", password }] }).success).toBe(valid);
    expect(contract.BackupPassphraseSchema.safeParse(password).success).toBe(length >= 12 && length <= 128);
  }
});

test("strict public resources refuse secret and storage columns", () => {
  for (const entry of roundTrips.filter((entry) => typeof entry.value === "object" && entry.value !== null)) {
    expect(entry.schema.safeParse({ ...entry.value as object, unexpected: true }).success).toBe(false);
  }
  for (const key of ["password", "passwordHash", "password_hash", "totpSecret", "totpSecretEnc"]) {
    expect(contract.UserSchema.safeParse({ ...user, [key]: "secret" }).success).toBe(false);
  }
  expect(contract.DnsCredentialSchema.safeParse({ ...dns, apiToken: "secret" }).success).toBe(false);
  expect(contract.CertificateSchema.safeParse({ ...certificate, privateKeyPem }).success).toBe(false);
  expect(contract.ApiTokenSchema.safeParse({ ...token, token: "secret" }).success).toBe(false);
  expect(contract.ApiTokenSchema.safeParse({ ...token, prefix: `npc_${"a".repeat(40)}` }).success).toBe(false);
  expect(contract.AccessListSchema.safeParse({ ...access, auth: [{ username: "user", passwordHash: "hash" }] }).success).toBe(false);
  expect(contract.ProxyHostInputSchema.safeParse({ ...proxyInput, ownerUserId: 2 }).success).toBe(false);
  expect(contract.ProxyHostInputSchema.safeParse({ ...proxyInput, locations: [location] }).success).toBe(false);
});

test("resource limits and cross-field rules", () => {
  expect(contract.StreamInputSchema.safeParse({ ...streamInput, tcpForwarding: false }).success).toBe(false);
  expect(contract.StreamSchema.safeParse({ ...streamInput, ...metadata, tcpForwarding: false }).success).toBe(false);
  expect(contract.StreamInputSchema.safeParse({ ...streamInput, tcpForwarding: false, udpForwarding: true }).success).toBe(true);
  expect(contract.ProxyHostInputSchema.safeParse({ ...proxyInput, locations: [locationInput, locationInput] }).success).toBe(false);
  expect(contract.AccessListInputSchema.safeParse({ ...accessInput, auth: [accessInput.auth[0], accessInput.auth[0]] }).success).toBe(false);
  expect(contract.AccessListInputSchema.safeParse({ ...accessInput, auth: [{ username: "existing" }] }).success).toBe(true);
  expect(contract.AccessListInputSchema.safeParse({ ...accessInput, auth: [{ username: "x", password: "short" }] }).success).toBe(false);
  expect(contract.ProxyHostInputSchema.safeParse({ ...proxyInput, locations: Array(101).fill(locationInput) }).success).toBe(false);
  expect(contract.AccessListInputSchema.safeParse({ ...accessInput, clients: Array(1001).fill(accessInput.clients[0]) }).success).toBe(false);
  expect(contract.RedirectionHostInputSchema.safeParse({ ...redirectInput, forwardHttpCode: 304 }).success).toBe(false);
  expect(contract.UserUpdateSchema.safeParse({}).success).toBe(false);
  for (const patch of [{}, { nginx: {} }, { acme: {} }, { acme: { unknown: "x" } }]) {
    expect(contract.SettingsPatchSchema.safeParse(patch).success).toBe(false);
  }
  for (const path of ["/etc/ca.pem", "/data/../ca.pem", "/data/./ca.pem", "/data//ca.pem", "/data/cert\n", "/data/"]) {
    expect(contract.SettingsPatchSchema.safeParse({ acme: { caBundlePath: path } }).success).toBe(false);
  }
  expect(contract.SettingsPatchSchema.safeParse({ acme: { caBundlePath: "/data/ca/pebble.pem" } }).success).toBe(true);
  expect(contract.SettingsPatchSchema.safeParse({ acme: { caBundlePath: null, profile: null, email: "admin@example.com" } }).success).toBe(true);
  expect(contract.AuditQuerySchema.safeParse({ from: "2026-10-30T00:00:00Z", to: timestamp }).success).toBe(false);
});

test("PEM headers and the 64 KiB limit are enforced before cryptographic server validation", () => {
  const header = "-----BEGIN CERTIFICATE-----\n";
  expect(contract.CertificatePemSchema.safeParse(header + "a".repeat(65536 - header.length)).success).toBe(true);
  expect(contract.CertificatePemSchema.safeParse(header + "a".repeat(65537 - header.length)).success).toBe(false);
  for (const pem of [" " + certificatePem, privateKeyPem, "-----BEGIN CERTIFICATE-----oops", "-----BEGIN CERTIFICATE-----\né"]) {
    expect(contract.CertificatePemSchema.safeParse(pem).success).toBe(false);
  }
  for (const kind of ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"]) {
    expect(contract.PrivateKeyPemSchema.safeParse(`-----BEGIN ${kind}-----\r\nTEST`).success).toBe(true);
  }
  expect(contract.PrivateKeyPemSchema.safeParse(certificatePem).success).toBe(false);
  expect(contract.PrivateKeyPemSchema.safeParse("-----BEGIN ENCRYPTED PRIVATE KEY-----\nTEST").success).toBe(false);
  expect(contract.CertificateRequestSchema.safeParse({ ...customRequest, chainPem: privateKeyPem }).success).toBe(false);
});

test("API token creation requires a unique scope set and an expiry in the next 365 days", () => {
  const now = Date.parse(timestamp);
  setSystemTime(now);
  try {
    const request: contract.ApiTokenCreate = { name: "Automation", scopes: ["read"], expiresAt: new Date(now + 365 * 86400000).toISOString() };
    expect(contract.ApiTokenCreateSchema.parse(request)).toEqual(request);
    for (const expiresAt of [timestamp, new Date(now - 1).toISOString(), new Date(now + 365 * 86400000 + 1).toISOString(), "2026-10-30", "2026-10-30T12:00:00+08:00"]) {
      expect(contract.ApiTokenCreateSchema.safeParse({ ...request, expiresAt }).success).toBe(false);
    }
    for (const scopes of [[], ["read", "read"], ["admin"], ["read", "write", "read"]]) {
      expect(contract.ApiTokenCreateSchema.safeParse({ ...request, scopes }).success).toBe(false);
    }
    expect(contract.ApiTokenCreateSchema.safeParse({ name: "No expiry", scopes: ["read"] }).success).toBe(false);
  } finally { setSystemTime(); }
});
