import { expect, test } from "bun:test";
import { createPrivateKey, generateKeyPairSync, X509Certificate } from "node:crypto";
import { join } from "node:path";
import { parseCertificate, validateClientCaUpload, validateUpload } from "./store";
import { certificatePem, privateKeyPem, chainPem, setupFixture, rsa3072CaPem, p521CaPem, p521ServerPem, p521KeyPem } from "./testing/fixture";

test.each([
  ["RSA-3072", rsa3072CaPem, null], ["P-521", p521CaPem, null], ["P-256", chainPem, "ec256"],
] as const)("client CA upload accepts %s and maps only lego key types", (_algorithm, certificatePem, keyType) => {
  const material = validateClientCaUpload({ provider: "custom", kind: "client_ca", name: "CA", certificatePem }, new Date("2026-10-30T12:00:00Z"));
  expect(material.keyType).toBe(keyType);
  expect(material.key).toBeNull();
  expect(material.domainNames).toEqual([]);
  expect(material.fullchain).toBe(certificatePem);
});

test("server upload still rejects a matching P-521 leaf and private key", () => {
  const certificate = new X509Certificate(p521ServerPem);
  expect(certificate.ca).toBe(false);
  expect(certificate.checkPrivateKey(createPrivateKey(p521KeyPem))).toBe(true);
  expect(() => validateUpload({ certificatePem: p521ServerPem, privateKeyPem: p521KeyPem }, new Date("2026-10-30T12:00:00Z"))).toThrow("unsupported key type");
});

test("committed X509 fixture parses subject, SANs, validity, issuer, serial and SHA256", () => {
  const parsed = parseCertificate(certificatePem);
  expect(parsed.subject).toBe("CN=example.test");
  expect(parsed.domainNames).toEqual(["example.test", "www.example.test"]);
  expect(parsed.issuer).toBe("CN=NPC-Test-Root");
  expect(parsed.serial).toBe("0D");
  expect(parsed.fingerprintSha256).toBe("99d82ada631a755cd04db5ebea6701855296ba77732c99a1d94ef7d6a2513756");
  expect(Date.parse(parsed.notBefore)).toBeLessThan(Date.parse(parsed.notAfter));
});
test("custom upload accepts a valid leaf/key/chain and rejects key mismatch, PEM shape, chain order and validity", () => {
  const now = new Date("2026-10-30T00:00:00Z");
  const good = { certificatePem, privateKeyPem, chainPem };
  expect(validateUpload(good, now).keyType).toBe("ec256");
  expect(validateUpload({ certificatePem: certificatePem + chainPem, privateKeyPem }, now).chain).toBe(chainPem);
  const otherKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  expect(() => validateUpload({ ...good, privateKeyPem: otherKey }, now)).toThrow("does not match");
  expect(() => validateUpload({ ...good, certificatePem: privateKeyPem }, now)).toThrow("Invalid");
  expect(() => validateUpload({ ...good, privateKeyPem: certificatePem }, now)).toThrow("Invalid");
  expect(() => validateUpload({ ...good, privateKeyPem: privateKeyPem + privateKeyPem }, now)).toThrow("exactly one");
  expect(() => validateUpload({ ...good, chainPem: certificatePem + chainPem }, now)).toThrow("chain");
  expect(() => validateUpload({ ...good, chainPem: chainPem + chainPem }, now)).toThrow("distinct");
  expect(() => validateUpload({ ...good, certificatePem: certificatePem + "garbage" }, now)).toThrow("only PEM");
  expect(() => validateUpload(good, new Date("2040-01-01T00:00:00Z"))).toThrow("expired");
  expect(() => validateUpload(good, new Date("2020-01-01T00:00:00Z"))).toThrow("not yet valid");
  expect(() => parseCertificate(chainPem)).toThrow("DNS SANs");
});
test("store installs through staging, publishes renewal files atomically, and uses fixed confined paths and 0600 keys", () => {
  const f = setupFixture();
  try {
    const material = validateUpload({ certificatePem, privateKeyPem, chainPem }, f.now());
    f.store.install(1, material);
    f.store.install(1, material);
    expect(f.store.pathsFor(1)).toEqual({ fullchain: join(f.config.dataDir, "certs/1/fullchain.pem"),
      key: join(f.config.dataDir, "certs/1/privkey.pem"), chain: join(f.config.dataDir, "certs/1/chain.pem") });
    expect(f.files.mode(f.store.pathsFor(1).key)).toBe(0o600);
    expect(f.store.download(1)).toBe(certificatePem + chainPem);
    expect(f.files.list(join(f.config.dataDir, "certs"))).toEqual(["1"]);
    expect(() => f.store.pathsFor(-1)).toThrow();
    f.store.remove(1);
    expect(f.files.exists(join(f.config.dataDir, "certs/1"))).toBe(false);
  } finally { f.cleanup(); }
});
test("renewal publication failure restores every previous file and cleans the staging directory", () => {
  const f = setupFixture();
  try {
    const material = validateUpload({ certificatePem, privateKeyPem, chainPem }, f.now());
    f.store.install(1, material);
    const rename = f.files.rename.bind(f.files);
    let attempts = 0;
    f.files.rename = (source, target) => {
      if (++attempts === 2) throw new Error("Simulated rename failure");
      rename(source, target);
    };
    expect(() => f.store.install(1, material)).toThrow("rename failure");
    expect(f.store.download(1)).toBe(material.fullchain);
    expect(f.files.readText(f.store.pathsFor(1).key)).toBe(material.key);
    expect(f.files.mode(f.store.pathsFor(1).key)).toBe(0o600);
    expect(f.files.list(join(f.config.dataDir, "certs"))).toEqual(["1"]);
  } finally { f.cleanup(); }
});
test("lego wildcard filename translation reads the underscore output and rejects invalid issuer output", () => {
  const f = setupFixture();
  try {
    const prefix = join(f.config.dataDir, "acme", "certificates", "_.example.test");
    f.files.mkdir(join(f.config.dataDir, "acme", "certificates"));
    f.files.writeText(prefix + ".crt", certificatePem + chainPem);
    f.files.writeText(prefix + ".key", privateKeyPem);
    f.files.writeText(prefix + ".issuer.crt", chainPem);
    expect(f.store.fromLego("*.example.test", f.now()).serial).toBe("0D");
    f.files.writeText(prefix + ".issuer.crt", certificatePem);
    expect(() => f.store.fromLego("*.example.test", f.now())).toThrow("disagree");
  } finally { f.cleanup(); }
});
test("lego output from Let's Encrypt, with a blank line before each chain certificate, is accepted", () => {
  const f = setupFixture();
  try {
    const prefix = join(f.config.dataDir, "acme", "certificates", "example.test");
    f.files.mkdir(join(f.config.dataDir, "acme", "certificates"));
    f.files.writeText(prefix + ".crt", certificatePem + "\n" + chainPem);
    f.files.writeText(prefix + ".key", privateKeyPem);
    f.files.writeText(prefix + ".issuer.crt", "\n" + chainPem);
    const material = f.store.fromLego("example.test", f.now());
    expect(material.serial).toBe("0D");
    expect(material.fullchain).toBe(certificatePem.trim() + "\n" + chainPem.trim() + "\n");
    f.files.writeText(prefix + ".issuer.crt", "\nnot a certificate\n");
    expect(() => f.store.fromLego("example.test", f.now())).toThrow("not valid PEM");
  } finally { f.cleanup(); }
});
