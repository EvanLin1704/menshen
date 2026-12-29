import { expect, test } from "bun:test";
import { acme, custom, setupFixture, admin, operator, viewer, result, certificatePem, rsa3072CaPem, p521CaPem, p521ServerPem, p521KeyPem } from "./testing/fixture";

test.each([["RSA-3072", rsa3072CaPem], ["P-521", p521CaPem]])("%s client CAs persist null keyType from insertion through list/get", async (name, certificatePem) => {
  const f = setupFixture();
  try {
    const install = f.store.install.bind(f.store);
    f.store.install = (id, material) => {
      expect(f.db.query("SELECT key_type FROM certificates WHERE id = ?", [id])[0]?.key_type).toBeNull();
      install(id, material);
    };
    const item = await f.service.request({ provider: "custom", kind: "client_ca", name, certificatePem }, admin);
    expect(item).toMatchObject({ kind: "client_ca", provider: "custom", keyType: null, status: "issued", domainNames: [] });
    expect(f.db.query("SELECT key_type FROM certificates WHERE id = ?", [item.id])[0]?.key_type).toBeNull();
    expect(f.service.get(item.id, viewer)).toEqual(item);
    expect(f.service.list({}, viewer).items).toEqual([item]);
    expect(f.service.download(item.id, viewer)).toBe(certificatePem);
    expect(f.files.list(`${f.config.dataDir}/certs/${item.id}`)).toEqual(["fullchain.pem"]);
  } finally { f.cleanup(); }
});

test("unsupported server keys are rejected before inserting a certificate", async () => {
  const f = setupFixture();
  try {
    await Promise.resolve(expect(f.service.request({ provider: "custom", name: "P-521 server", certificatePem: p521ServerPem, privateKeyPem: p521KeyPem }, admin)).rejects.toThrow("unsupported key type"));
    expect(f.service.list({}, admin).total).toBe(0);
  } finally { f.cleanup(); }
});

test("ACME transitions pending → issued, keeps metadata/timestamps, and rejects duplicate lego state", async () => {
  const f = setupFixture();
  try {
    const original = f.spawn.run.bind(f.spawn);
    f.spawn.run = async (argv, options) => {
      expect(f.service.list({}, admin).items[0]?.status).toBe("pending");
      return original(argv, options);
    };
    const item = await f.service.request(acme, operator);
    expect(item.status).toBe("issued");
    expect(item.ownerUserId).toBe(2);
    expect(item.lastAttemptAt).toBe(f.now().toISOString());
    expect(item.lastError).toBeNull();
    expect(item.renewedAt).toBeNull();
    expect(item.nextRenewalCheckAt).toBe("2026-10-31T12:00:00.000Z");
    expect(f.service.lookup.exists(item.id)).toBe(true);
    expect(f.service.lookup.pathsFor(item.id)?.key).toContain("privkey.pem");
    expect(f.service.get(item.id, viewer)).toEqual(item);
    await Promise.resolve(expect(f.service.request(acme, admin)).rejects.toThrow("first domain"));
    expect(f.service.lookup.pathsFor(999)).toBeUndefined();
  } finally { f.cleanup(); }
});
test("failures and timeouts persist safe errors, retain installed files and recover on a subsequent attempt", async () => {
  const f = setupFixture();
  try {
    const item = await f.service.request(acme, admin);
    const originalFiles = f.store.download(item.id);
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 1, stderr: "CA unavailable" }));
    const failed = await f.service.renew(item.id, admin);
    expect(failed.status).toBe("failed");
    expect(failed.lastError).toContain("CA unavailable");
    expect(f.store.download(item.id)).toBe(originalFiles);
    expect(failed.fingerprintSha256).toBe(item.fingerprintSha256);
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 137, durationMs: 600_001 }));
    expect((await f.service.renew(item.id)).lastError).toContain("timeout");
    f.setBehavior(() => Promise.resolve(result));
    const recovered = await f.service.renew(item.id);
    expect(recovered.status).toBe("issued");
    expect(recovered.lastError).toBeNull();
    expect(recovered.renewedAt).toBeNull();
    expect(f.logs.join(" ")).toContain("CA unavailable");
  } finally { f.cleanup(); }
});
test("initial failures are retained as failed records with no installed lookup paths", async () => {
  const f = setupFixture();
  try {
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 1, stderr: "failed issuance" }));
    const item = await f.service.request(acme, admin);
    expect(item.status).toBe("failed");
    expect(item.notAfter).toBeNull();
    expect(f.service.lookup.pathsFor(item.id)).toBeUndefined();
  } finally { f.cleanup(); }
});
test("removal clears lego state so the first domain can be requested again", async () => {
  const f = setupFixture();
  try {
    const item = await f.service.request(acme, admin);
    await f.service.remove(item.id, admin);
    expect(f.files.list(`${f.config.dataDir}/acme/certificates`)).toEqual([]);
    expect((await f.service.request(acme, admin)).status).toBe("issued");
  } finally { f.cleanup(); }
});
test("ACME preserves the requested first domain when a CA reorders SANs, keeping renewals on the same lego state", async () => {
  const f = setupFixture();
  try {
    const request = { ...acme, domainNames: ["www.example.test", "example.test"] };
    const item = await f.service.request(request, admin);
    expect(item.domainNames).toEqual(request.domainNames);
    const renewed = await f.service.renew(item.id);
    expect(renewed.domainNames).toEqual(request.domainNames);
    const argv = f.calls.at(-1)?.argv ?? [];
    expect(argv.at(argv.indexOf("-d") + 1)).toBe("www.example.test");
    expect(f.files.list(`${f.config.dataDir}/acme/certificates`).sort()).toEqual([
      "www.example.test.crt", "www.example.test.issuer.crt", "www.example.test.key",
    ]);
  } finally { f.cleanup(); }
});
test("custom certificates are issued, expired is computed on reads, and ownership/delete guard is enforced", async () => {
  let inUse = true;
  const f = setupFixture({ inUse: () => inUse });
  try {
    const item = await f.service.request(custom, operator);
    expect(item.status).toBe("issued");
    expect(item.nextRenewalCheckAt).toBeNull();
    expect(f.service.download(item.id, viewer)).toContain(certificatePem);
    await Promise.resolve(expect(f.service.renew(item.id, operator)).rejects.toThrow("Custom certificates"));
    await Promise.resolve(expect(f.service.remove(item.id, operator)).rejects.toThrow("in use"));
    const other = { ...operator, userId: 7 };
    await Promise.resolve(expect(f.service.update(item.id, { name: "Stolen" }, other)).rejects.toThrow("ownership"));
    await Promise.resolve(expect(f.service.remove(item.id, viewer)).rejects.toThrow("ownership"));
    expect(() => f.service.request(custom, viewer)).toThrow("ownership");
    await f.service.update(item.id, { name: "Updated" }, admin);
    expect(f.service.get(item.id, viewer).name).toBe("Updated");
    f.setTime(new Date("2040-01-01T00:00:00Z"));
    expect(f.service.get(item.id, viewer).status).toBe("expired");
    expect(f.service.list({}, viewer).items[0]?.status).toBe("expired");
    inUse = false;
    await f.service.remove(item.id, admin);
    expect(f.service.lookup.exists(item.id)).toBe(false);
    expect(() => f.service.get(item.id, admin)).toThrow("not found");
  } finally { f.cleanup(); }
});
test("request validation refuses HTTP wildcards, missing settings, foreign DNS credentials and scope violations", async () => {
  const f = setupFixture();
  try {
    await Promise.resolve(expect(f.service.request({ ...acme, domainNames: ["*.example.test"] }, admin)).rejects.toThrow("DNS-01"));
    const credential = f.dns.create({ name: "Admin token", provider: "cloudflare", apiToken: "token" }, admin);
    await Promise.resolve(expect(f.service.request({ ...acme, challenge: "dns-01", dnsCredentialId: credential.id }, operator)).rejects.toThrow("ownership"));
    expect(() => f.service.list({}, { ...operator, kind: "api_token", tokenScopes: ["write"] })).toThrow("scope");
    expect(() => f.service.request(custom, { ...operator, kind: "api_token", tokenScopes: ["read"] })).toThrow("scope");
    f.settings.write({ tosAcceptedAt: null });
    await Promise.resolve(expect(f.service.request(acme, admin)).rejects.toThrow("terms"));
  } finally { f.cleanup(); }
});
test("DNS issuance errors redact the decrypted token and hook password before DB persistence and logging", async () => {
  const f = setupFixture();
  try {
    const token = "private-token-for-test";
    const credential = f.dns.create({ name: "Token", provider: "cloudflare", apiToken: token }, admin);
    let password = "";
    f.setBehavior(() => {
      password = f.calls.at(-1)?.env.HTTPREQ_PASSWORD ?? "";
      return Promise.resolve({ ...result, exitCode: 1, stderr: `error ${token} ${password}` });
    });
    const item = await f.service.request({ ...acme, challenge: "dns-01", dnsCredentialId: credential.id }, admin);
    expect(item.status).toBe("failed");
    expect(item.lastError).toContain("[REDACTED]");
    expect(JSON.stringify(f.service.list({}, admin))).not.toContain(token);
    expect(f.logs.join(" ")).not.toContain(token);
    expect(password).toHaveLength(43);
    expect(JSON.stringify(f.service.list({}, admin))).not.toContain(password);
    expect(f.logs.join(" ")).not.toContain(password);
  } finally { f.cleanup(); }
});

test("client CA uploads store only a private fullchain and expose kind, empty SANs and computed expiry", async () => {
  const f = setupFixture();
  try {
    const { chainPem, privateKeyPem } = await import("./testing/fixture");
    const input = { provider: "custom", kind: "client_ca", name: "Client CA", certificatePem: chainPem };
    const item = await f.service.request(input, admin);
    expect(item).toMatchObject({ provider: "custom", kind: "client_ca", status: "issued", domainNames: [], challenge: null, dnsCredentialId: null,
      keyType: "ec256", nextRenewalCheckAt: null });
    expect(f.files.list(`${f.config.dataDir}/certs/${item.id}`)).toEqual(["fullchain.pem"]);
    expect(f.files.mode(f.store.pathsFor(item.id).fullchain)).toBe(0o600);
    expect(f.service.download(item.id, viewer)).toBe(chainPem);
    expect(f.service.list({}, viewer).items).toEqual([item]);
    expect(f.service.lookup.pathsFor(item.id)).toEqual({ fullchain: f.store.pathsFor(item.id).fullchain, key: f.store.pathsFor(item.id).key });
    for (const pem of [certificatePem, chainPem + certificatePem, chainPem + chainPem, chainPem + privateKeyPem]) {
      await Promise.resolve(expect(Promise.resolve().then(() => f.service.request({ ...input, certificatePem: pem }, admin))).rejects.toThrow());
    }
    expect(() => f.service.request({ ...input, privateKeyPem }, admin)).toThrow();
    expect(f.service.list({}, viewer).total).toBe(1);
    f.setTime(new Date("2040-01-01T00:00:00Z"));
    expect(f.service.get(item.id, viewer).status).toBe("expired");
    expect(f.service.list({}, viewer).items[0]?.status).toBe("expired");
    expect(f.logs).toEqual([]);
    await f.service.remove(item.id, admin);
    expect(f.files.exists(`${f.config.dataDir}/certs/${item.id}`)).toBe(false);
  } finally { f.cleanup(); }
});
