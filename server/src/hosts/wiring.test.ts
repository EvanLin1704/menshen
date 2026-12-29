import { expect, test } from "bun:test";
import { ApiErrorSchema, AccessListMutationResponseSchema, CertificateMutationResponseSchema, ProxyHostMutationResponseSchema,
  DeleteMutationResponseSchema, SettingsMutationResponseSchema, UserSchema, AccessListPageSchema, SessionInfoSchema, LoginResponseSchema,
  NginxStatusSchema, AuditPageSchema, DeadHostMutationResponseSchema, RedirectionHostMutationResponseSchema, z } from "@npc/shared";
import { custom } from "../certs/testing/fixture";
import { wiredFixture, proxyInput, accessInput } from "./testing";

const error = async (response: Response, status: number, code: string) => {
  expect(response.status).toBe(status); expect(String(ApiErrorSchema.parse(await response.json()).error.code)).toBe(code);
};
test("fresh database migrations are embedded in order, idempotent and recorded before areas run", async () => {
  const f = await wiredFixture();
  try {
    expect(f.db.query("SELECT name FROM schema_migrations ORDER BY rowid").map((row) => row.name)).toEqual([
      "0001_init.sql", "0002_auth.sql", "0003_certificates.sql", "0004_nginx_hosts.sql", "0006_security.sql", "0015_stream_protection.sql", "0017_waf_tuning.sql", "0021_health_checks.sql", "0007_passkeys.sql", "0008_certificates_client_ca.sql", "0009_intel.sql", "0010_notifications.sql", "0011_advisory_status.sql", "0012_alpine_sources.sql", "0013_metrics.sql", "0014_general_settings.sql", "0016_ips.sql", "0018_access_log.sql", "0019_mcp.sql", "0020_mcp_proposals.sql", "0022_health_notifications.sql", "0005_import.sql",
    ]);
    const { migrateCore } = await import("../main"); migrateCore(f.db);
    const { migrateNginx } = await import("../nginx/migration"); migrateNginx(f.db);
    expect(f.db.query("SELECT name FROM schema_migrations ORDER BY name").map((row) => row.name)).toEqual([
      "0001_init.sql", "0002_auth.sql", "0003_certificates.sql", "0004_nginx_hosts.sql", "0005_import.sql", "0006_security.sql", "0007_passkeys.sql", "0008_certificates_client_ca.sql", "0009_intel.sql", "0010_notifications.sql", "0011_advisory_status.sql", "0012_alpine_sources.sql", "0013_metrics.sql", "0014_general_settings.sql", "0015_stream_protection.sql", "0016_ips.sql", "0017_waf_tuning.sql", "0018_access_log.sql", "0019_mcp.sql", "0020_mcp_proposals.sql", "0021_health_checks.sql", "0022_health_notifications.sql",
    ]);
    expect((await f.app.request("/healthz")).status).toBe(200);
    await error(await f.raw("/proxy-hosts"), 403, "setup_required");
    expect((await f.app.request("/setup")).status).toBe(200);
  } finally { f.cleanup(); }
});

test("fully wired setup, login without TOTP, host lifecycle, reference guards, settings and audit", async () => {
  const f = await wiredFixture();
  try {
    const initial = await f.admin();
    const admin = await f.identity("admin@example.test", "admin-password-123");
    expect(admin.session.totpEnabled).toBe(false);
    expect(SessionInfoSchema.parse(await (await admin.request("/session")).json()).csrfToken).toBe(admin.session.csrfToken);
    await error(await f.raw("/settings", "PATCH", { nginx: { publicHttpsPort: 18443 } }, { Cookie: admin.cookie }), 403, "forbidden");
    const access = AccessListMutationResponseSchema.parse(await (await admin.request("/access-lists", "POST", accessInput)).json());
    expect(access.item.auth).toEqual([{ username: "tester" }]);
    const stored = z.object({ password_hash: z.string() }).parse(f.db.query("SELECT password_hash FROM access_list_auth")[0]);
    expect(stored.password_hash).toStartWith("$2b$");
    expect(await Bun.password.verify("basic-password-123", stored.password_hash)).toBe(true);
    const cert = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", custom)).json());
    const input = { ...proxyInput, certificateId: cert.item.id, accessListId: access.item.id, locations: [
      { path: "/app", forwardScheme: "http", forwardHost: "127.0.0.1", forwardPort: 8099, advancedConfig: "" },
    ] };
    const created = await admin.request("/proxy-hosts", "POST", input); expect(created.status).toBe(201);
    const host = ProxyHostMutationResponseSchema.parse(await created.json());
    expect(host.item.ownerUserId).toBe(admin.session.user.id); expect(host.apply.status).toBe("applied");
    expect(host.item.locations[0]?.position).toBe(0);
    await error(await admin.request(`/access-lists/${access.item.id}`, "DELETE"), 409, "conflict");
    await error(await admin.request(`/certificates/${cert.item.id}`, "DELETE"), 409, "conflict");
    expect(ProxyHostMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${host.item.id}`, "PATCH", { ...input, forwardPort: 8090 })).json()).item.forwardPort).toBe(8090);
    expect(ProxyHostMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${host.item.id}/disable`, "POST")).json()).item.enabled).toBe(false);
    await error(await admin.request(`/certificates/${cert.item.id}`, "DELETE"), 409, "conflict");
    expect(ProxyHostMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${host.item.id}/enable`, "POST")).json()).item.enabled).toBe(true);
    const settings = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { nginx: { publicHttpsPort: 18443, defaultSite: { mode: "landing" } } })).json());
    expect(settings.apply.status).toBe("applied");
    expect(SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { acme: { email: "acme@example.test" } })).json()).apply.status).toBe("unchanged");
    expect(NginxStatusSchema.parse(await (await admin.request("/nginx/status")).json()).currentGeneration).not.toBeNull();
    expect((await admin.request("/nginx/generations")).status).toBe(200);
    expect((await admin.request(`/nginx/generations/${settings.apply.generationId}/files`)).status).toBe(200);
    expect(DeleteMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${host.item.id}`, "DELETE")).json()).item).toBeNull();
    expect((await admin.request(`/access-lists/${access.item.id}`, "DELETE")).status).toBe(200);
    expect((await admin.request(`/certificates/${cert.item.id}`, "DELETE")).status).toBe(200);
    const audit = AuditPageSchema.parse(await (await admin.request("/audit?perPage=200")).json());
    for (const action of ["proxy_hosts.create", "proxy_hosts.update", "proxy_hosts.disable", "proxy_hosts.enable", "proxy_hosts.delete", "access_lists.create", "settings.update", "nginx.apply"]) expect(audit.items.some((entry) => entry.action === action)).toBe(true);
    expect(JSON.stringify(audit)).not.toContain("basic-password-123");
    expect(JSON.stringify(audit)).not.toContain("$2b$");
    expect((await initial.request("/auth/logout", "POST")).status).toBe(204);
    expect((await admin.request("/session")).status).toBe(200);
    expect(LoginResponseSchema.parse(await (await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "admin-password-123" })).json()).kind).toBe("session");
  } finally { f.cleanup(); }
}, 20000);

test("operators own mutations, share reads, cannot supply or clear advanced configuration; viewers and token scopes", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    for (const role of ["operator", "viewer"]) expect((await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "role-password-123", role })).status).toBe(201);
    const operator = await f.identity("operator@example.test", "role-password-123");
    const viewer = await f.identity("viewer@example.test", "role-password-123");
    const user = UserSchema.parse(await (await admin.request("/users/2")).json()); expect(user.role).toBe("operator");
    const host = ProxyHostMutationResponseSchema.parse(await (await operator.request("/proxy-hosts", "POST", proxyInput)).json());
    expect(host.item.ownerUserId).toBe(operator.session.user.id);
    expect((await admin.request(`/proxy-hosts/${host.item.id}`)).status).toBe(200);
    await error(await operator.request("/proxy-hosts", "POST", { ...proxyInput, advancedConfig: "add_header X-Test secret;" }), 403, "forbidden");
    await error(await operator.request("/proxy-hosts", "POST", { ...proxyInput, locations: [{ path: "/x", forwardScheme: "http", forwardHost: "localhost", forwardPort: 8080, advancedConfig: "return 204;" }] }), 403, "forbidden");
    expect((await admin.request(`/proxy-hosts/${host.item.id}`, "PATCH", { ...proxyInput, advancedConfig: "add_header X-Test secret;" })).status).toBe(200);
    await error(await operator.request(`/proxy-hosts/${host.item.id}`, "PATCH", proxyInput), 403, "forbidden");
    const other = ProxyHostMutationResponseSchema.parse(await (await admin.request("/proxy-hosts", "POST", proxyInput)).json());
    await error(await operator.request(`/proxy-hosts/${other.item.id}`, "DELETE"), 403, "forbidden");
    await error(await operator.request(`/proxy-hosts/${other.item.id}/disable`, "POST"), 403, "forbidden");
    await error(await viewer.request("/proxy-hosts", "POST", proxyInput), 403, "forbidden");
    await error(await operator.request("/settings", "PATCH", { nginx: { publicHttpsPort: 18443 } }), 403, "forbidden");
    await error(await operator.request("/nginx/apply", "POST"), 403, "forbidden");
    await error(await viewer.request("/nginx/generations/1/files"), 403, "forbidden");
    expect(AccessListPageSchema.parse(await (await operator.request("/access-lists")).json()).total).toBe(0);
    const audit = AuditPageSchema.parse(await (await admin.request("/audit?perPage=200")).json());
    expect(JSON.stringify(audit)).not.toContain("add_header X-Test secret");
  } finally { f.cleanup(); }
}, 20000);

test("all host collections expose CRUD and enable/disable; stream uniqueness is per protocol even when disabled", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const cases = [
      ["redirection-hosts", { domainNames: ["redirect.test"], forwardScheme: "auto", forwardDomainName: "example.test", forwardHttpCode: 302, preservePath: true, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, blockExploits: false, advancedConfig: "", enabled: true }],
      ["dead-hosts", { domainNames: ["dead.test"], certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true }],
      ["streams", { incomingPort: 19000, forwardingHost: "127.0.0.1", forwardingPort: 9000, tcpForwarding: true, udpForwarding: false, enabled: true }],
    ] as const;
    const itemSchema = z.object({ item: z.object({ id: z.number(), enabled: z.boolean() }), apply: z.object({ status: z.string() }) });
    for (const [path, data] of cases) {
      const created = await admin.request(`/${path}`, "POST", data); expect(created.status).toBe(201);
      const result = itemSchema.parse(await created.json()); const resource = `/${path}/${result.item.id}`;
      expect((await admin.request(`/${path}?page=1&perPage=1`)).status).toBe(200);
      expect((await admin.request(resource)).status).toBe(200);
      expect((await admin.request(resource, "PATCH", data)).status).toBe(200);
      expect(itemSchema.parse(await (await admin.request(`${resource}/disable`, "POST")).json()).item.enabled).toBe(false);
      if (path === "streams") {
        await error(await admin.request(`/${path}`, "POST", data), 409, "conflict");
        expect((await admin.request(`/${path}`, "POST", { ...data, tcpForwarding: false, udpForwarding: true })).status).toBe(201);
        await error(await admin.request(`/${path}`, "POST", { ...data, udpForwarding: true }), 409, "conflict");
      }
      expect(itemSchema.parse(await (await admin.request(`${resource}/enable`, "POST")).json()).item.enabled).toBe(true);
      expect((await admin.request(resource, "DELETE")).status).toBe(200);
    }
  } finally { f.cleanup(); }
}, 20000);

test("strict boundaries, bcrypt constraints, committed failed/rolled-back apply, and transaction rollback", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    for (const data of [{ ...proxyInput, ownerUserId: 1 }, { ...proxyInput, certificateId: 999 }, { ...proxyInput, accessListId: 999 }]) await error(await admin.request("/proxy-hosts", "POST", data), 400, "validation");
    await error(await admin.request("/proxy-hosts?page=1&page=2"), 400, "validation");
    await error(await admin.request("/proxy-hosts?perPage=201"), 400, "validation");
    await error(await admin.request("/proxy-hosts/0"), 400, "validation");
    await error(await admin.request("/access-lists", "POST", { ...accessInput, auth: [{ username: "tester", password: "a".repeat(73) }] }), 400, "validation");
    const nul = await admin.request("/access-lists", "POST", { ...accessInput, auth: [{ username: "tester", password: "long-password\0" }] });
    expect(ApiErrorSchema.parse(await nul.json()).error.details).toEqual([{ code: "custom", path: ["auth", 0, "password"], message: "Invalid value" }]);
    await error(await admin.request("/access-lists", "POST", { ...accessInput, auth: [{ username: "tester" }] }), 400, "validation");
    f.reject(true);
    const failed = ProxyHostMutationResponseSchema.parse(await (await admin.request("/proxy-hosts", "POST", proxyInput)).json());
    expect(failed.apply.status).toBe("failed"); expect(failed.apply.error).toBe("nginx_rejected");
    expect((await admin.request(`/proxy-hosts/${failed.item.id}`)).status).toBe(200);
    f.reject(false); f.rollbackNext();
    const rolledBack = ProxyHostMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${failed.item.id}`, "PATCH", { ...proxyInput, forwardPort: 9999 })).json());
    expect(rolledBack.apply.status).toBe("rolled_back"); expect(rolledBack.item.forwardPort).toBe(9999);
    f.db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'secret internal failure'); END");
    const internal = await admin.request("/proxy-hosts", "POST", proxyInput);
    expect(internal.status).toBe(500); const payload = ApiErrorSchema.parse(await internal.json());
    expect(String(payload.error.code)).toBe("internal"); expect(JSON.stringify(payload)).not.toContain("secret internal failure");
    expect(payload.error.details).toHaveProperty("requestId");
    expect(f.db.query("SELECT id FROM proxy_hosts")).toHaveLength(1);
    await error(await admin.request("/missing"), 404, "not_found");
    await error(await admin.request("/settings", "PATCH", { acme: { caBundlePath: "/data/missing-ca.pem" } }), 400, "validation");
  } finally { f.cleanup(); }
}, 20000);

test("bearer scopes and operator ownership are enforced on the wired hosts routes", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const readToken = z.object({ token: z.string() }).parse(await (await admin.request("/api-tokens", "POST", {
      name: "Read only", scopes: ["read"], expiresAt: "2026-11-02T12:00:00.000Z",
    })).json()).token;
    const writeToken = z.object({ token: z.string() }).parse(await (await admin.request("/api-tokens", "POST", {
      name: "Write only", scopes: ["write"], expiresAt: "2026-11-02T12:00:00.000Z",
    })).json()).token;
    expect((await f.raw("/proxy-hosts", "GET", undefined, { Authorization: `Bearer ${readToken}` })).status).toBe(200);
    await error(await f.raw("/proxy-hosts", "POST", proxyInput, { Authorization: `Bearer ${readToken}` }), 403, "forbidden");
    await error(await f.raw("/proxy-hosts", "GET", undefined, { Authorization: `Bearer ${writeToken}` }), 403, "forbidden");
    expect((await f.raw("/proxy-hosts", "POST", proxyInput, { Authorization: `Bearer ${writeToken}` })).status).toBe(201);
    const before = f.db.query("SELECT id FROM access_lists").length;
    const created = AccessListMutationResponseSchema.parse(await (await admin.request("/access-lists", "POST", accessInput)).json());
    const changed = { ...accessInput, auth: [{ username: "tester", password: "new-basic-password-123" }] };
    expect((await admin.request(`/access-lists/${created.item.id}`, "PATCH", changed)).status).toBe(200);
    const hashBefore = z.object({ password_hash: z.string() }).parse(f.db.query("SELECT password_hash FROM access_list_auth WHERE access_list_id = ?", [created.item.id])[0]).password_hash;
    expect((await admin.request(`/access-lists/${created.item.id}`, "PATCH", { ...changed, auth: [{ username: "tester" }] })).status).toBe(200);
    expect(z.object({ password_hash: z.string() }).parse(f.db.query("SELECT password_hash FROM access_list_auth WHERE access_list_id = ?", [created.item.id])[0]).password_hash).toBe(hashBefore);
    await error(await admin.request(`/access-lists/${created.item.id}`, "PATCH", { ...changed, auth: [{ username: "tester" }, { username: "newcomer" }] }), 400, "validation");
    const hash = z.string().parse(f.db.query("SELECT password_hash FROM access_list_auth WHERE access_list_id = ?", [created.item.id])[0]?.password_hash);
    expect(await Bun.password.verify("new-basic-password-123", hash)).toBe(true);
    expect(f.db.query("SELECT id FROM access_lists")).toHaveLength(before + 1);
    expect(f.db.query("SELECT id FROM audit_log WHERE action = 'access_lists.create' AND object_id = ?", [created.item.id])).toHaveLength(1);
    expect(f.db.query("SELECT id FROM audit_log WHERE action = 'access_lists.update' AND object_id = ?", [created.item.id])).toHaveLength(2);
  } finally { f.cleanup(); }
});

test("every host/settings/nginx route is authenticated and every mutation rejects viewers", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    await admin.request("/users", "POST", { email: "viewer@example.test", name: "Viewer", password: "viewer-password-123", role: "viewer" });
    const viewer = await f.identity("viewer@example.test", "viewer-password-123");
    const routes: [string, string][] = [];
    for (const collection of ["proxy-hosts", "redirection-hosts", "dead-hosts", "streams", "access-lists"]) {
      routes.push(["GET", `/${collection}`], ["GET", `/${collection}/1`], ["POST", `/${collection}`], ["PATCH", `/${collection}/1`], ["DELETE", `/${collection}/1`]);
      if (collection !== "access-lists") routes.push(["POST", `/${collection}/1/enable`], ["POST", `/${collection}/1/disable`]);
    }
    routes.push(["GET", "/settings"], ["PATCH", "/settings"], ["GET", "/nginx/status"], ["GET", "/nginx/generations"], ["GET", "/nginx/generations/1/files"], ["POST", "/nginx/apply"]);
    expect(routes).toHaveLength(39);
    for (const [method, path] of routes) {
      await error(await f.raw(path, method), 401, "unauthenticated");
      const response = await viewer.request(path, method);
      if (method !== "GET" || path.endsWith("/files")) await error(response, 403, "forbidden");
      else expect([200, 404]).toContain(response.status);
    }
  } finally { f.cleanup(); }
});

test("disabled redirection and dead hosts retain certificate usage, and settings audit failure rolls back", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const cert = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", custom)).json());
    const base = { domainNames: ["reference.test"], certificateId: cert.item.id, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: false };
    for (const [path, body] of [["dead-hosts", base], ["redirection-hosts", { ...base, forwardScheme: "auto", forwardDomainName: "example.test", forwardHttpCode: 301, preservePath: false, blockExploits: false }]] as const) {
      const host = z.object({ item: z.object({ id: z.number() }) }).parse(await (await admin.request(`/${path}`, "POST", body)).json());
      await error(await admin.request(`/certificates/${cert.item.id}`, "DELETE"), 409, "conflict");
      expect((await admin.request(`/${path}/${host.item.id}`, "DELETE")).status).toBe(200);
    }
    expect((await admin.request(`/certificates/${cert.item.id}`, "DELETE")).status).toBe(200);
    const before = f.areas.settings.read();
    f.db.execute("CREATE TRIGGER reject_settings_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'private failure'); END");
    await error(await admin.request("/settings", "PATCH", { nginx: { publicHttpsPort: 19043 }, acme: { email: "new@example.test" } }), 500, "internal");
    expect(f.areas.settings.read()).toEqual(before);
  } finally { f.cleanup(); }
});

test("P2 host fields persist, validate cross-field rules, preserve CA usage, and reset with P1 replacements", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const { chainPem } = await import("../certs/testing/fixture");
    const server = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", custom)).json()).item;
    const ca = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", {
      provider: "custom", kind: "client_ca", name: "Client CA", certificatePem: chainPem,
    })).json()).item;
    expect(server.kind).toBe("server"); expect(ca.kind).toBe("client_ca");
    const security = { wafMode: "detect", wafRemediation: "captcha", wafBodyInspection: false, rateLimitPreset: "strict",
      headerPreset: "custom", customCsp: "default-src https:", hstsPreload: true, geoMode: "allow", geoCountries: ["TW", "US"],
      forwardAuthUrl: "https://auth.example.test:9443/check", clientCaCertificateId: ca.id, proxyProtocolOut: false };
    const response = await admin.request("/proxy-hosts", "POST", { ...proxyInput, ...security });
    expect(response.status).toBe(201);
    const host = ProxyHostMutationResponseSchema.parse(await response.json()).item;
    expect(host).toMatchObject(security);
    expect(f.db.query("SELECT geo_countries, waf_body_inspection, proxy_protocol_out FROM proxy_hosts WHERE id = ?", [host.id])[0])
      .toEqual({ geo_countries: '["TW","US"]', waf_body_inspection: 0, proxy_protocol_out: 0 });
    expect(z.object({ clientCaCertificateId: z.number() }).parse(await (await admin.request(`/proxy-hosts/${host.id}`)).json()).clientCaCertificateId).toBe(ca.id);
    await error(await admin.request(`/certificates/${ca.id}`, "DELETE"), 409, "conflict");
    expect((await admin.request(`/proxy-hosts/${host.id}/disable`, "POST")).status).toBe(200);
    await error(await admin.request(`/certificates/${ca.id}`, "DELETE"), 409, "conflict");
    for (const invalid of [
      { forwardAuthUrl: "file:///etc/passwd" }, { clientCaCertificateId: server.id }, { clientCaCertificateId: 999 },
      { geoMode: "deny", geoCountries: [] }, { headerPreset: "basic", customCsp: "default-src https:" }, { certificateId: ca.id }, { proxyProtocolOut: true },
    ]) await error(await admin.request(`/proxy-hosts/${host.id}`, "PATCH", { ...proxyInput, ...security, ...invalid }), 400, "validation");
    expect(f.areas.settings.read().security.captcha).toBeNull();
    const reset = ProxyHostMutationResponseSchema.parse(await (await admin.request(`/proxy-hosts/${host.id}`, "PATCH", proxyInput)).json()).item;
    const { proxySecurity } = await import("../nginx/fixtures");
    expect(reset).toMatchObject(proxySecurity);
    expect((await admin.request(`/certificates/${ca.id}`, "DELETE")).status).toBe(200);
    const common = { wafMode: "block", headerPreset: "custom", customCsp: "default-src https:", hstsPreload: true, geoMode: "deny", geoCountries: ["CN"] };
    const base = { domainNames: ["p2.test"], certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true };
    for (const [path, input] of [["dead-hosts", base], ["redirection-hosts", { ...base, forwardScheme: "auto", forwardDomainName: "example.test", forwardHttpCode: 301, preservePath: true, blockExploits: false }]] as const) {
      const result = await admin.request(`/${path}`, "POST", { ...input, ...common });
      expect(result.status).toBe(201);
      const payload: unknown = await result.json();
      const item = path === "dead-hosts" ? DeadHostMutationResponseSchema.parse(payload).item : RedirectionHostMutationResponseSchema.parse(payload).item;
      expect(item).toMatchObject(common);
      await error(await admin.request(`/${path}/${item.id}`, "PATCH", { ...input, ...common, geoCountries: [] }), 400, "validation");
      await error(await admin.request(`/${path}/${item.id}`, "PATCH", { ...input, ...common, headerPreset: "strict" }), 400, "validation");
      expect((await admin.request(`/${path}/${item.id}`)).status).toBe(200);
    }
  } finally { f.cleanup(); }
}, 20000);

test("admin host certificate kinds, coverage and collisions validate; disabled references guard both certificate kinds", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const { chainPem } = await import("../certs/testing/fixture");
    const server = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", custom)).json()).item;
    const ca = CertificateMutationResponseSchema.parse(await (await admin.request("/certificates", "POST", { provider: "custom", kind: "client_ca", name: "CA", certificatePem: chainPem })).json()).item;
    const host = { enabled: true, domainName: "example.test", certificateId: server.id, allowCidrs: ["127.0.0.1"], clientCaCertificateId: ca.id, http3: false };
    for (const invalid of [{ certificateId: ca.id }, { clientCaCertificateId: server.id }, { domainName: "uncovered.test" }, { certificateId: 999 }]) {
      await error(await admin.request("/settings", "PATCH", { security: { adminHost: { ...host, ...invalid } } }), 400, "validation");
    }
    const key = `${f.config.dataDir}/certs/${server.id}/privkey.pem`;
    f.files.rename(key, key + ".held");
    await error(await admin.request("/settings", "PATCH", { security: { adminHost: host } }), 400, "validation");
    f.files.rename(key + ".held", key);
    expect((await admin.request("/proxy-hosts", "POST", proxyInput)).status).toBe(201);
    await error(await admin.request("/settings", "PATCH", { security: { adminHost: host } }), 400, "validation");
    expect((await admin.request("/proxy-hosts/1", "DELETE")).status).toBe(200);
    const accepted = await admin.request("/settings", "PATCH", { security: { adminHost: host } });
    expect(accepted.status).toBe(200);
    expect(SettingsMutationResponseSchema.parse(await accepted.json()).item.security.adminHost).toEqual(host);
    expect((await admin.request("/settings", "PATCH", { security: { adminHost: { ...host, enabled: false } } })).status).toBe(200);
    for (const id of [server.id, ca.id]) await error(await admin.request(`/certificates/${id}`, "DELETE"), 409, "conflict");
    expect((await admin.request("/settings", "PATCH", { security: { adminHost: { ...host, enabled: false, domainName: null, certificateId: null, clientCaCertificateId: null } } })).status).toBe(200);
    for (const id of [server.id, ca.id]) expect((await admin.request(`/certificates/${id}`, "DELETE")).status).toBe(200);
  } finally { f.cleanup(); }
}, 20000);
