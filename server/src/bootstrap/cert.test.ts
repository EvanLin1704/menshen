import { expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { join } from "node:path";
import { ensureBootstrapCertificate } from "./cert";
import { createTestLayout, unsafeSymlinkForTest } from "../testing/fixtures";

const openssl = existsSync("/usr/bin/openssl") ? "/usr/bin/openssl" : existsSync("/usr/local/bin/openssl") ? "/usr/local/bin/openssl" : undefined;
if (!openssl) console.log("SKIP bootstrap certificate generation: host openssl is unavailable");
test.skipIf(!openssl)("bootstrap identity is P-256, private, valid for ten years and reused across startup", async () => {
  const fixture = createTestLayout();
  const { files } = fixture;
  const directory = fixture.config.dataDir;
  const key = join(directory, "certs/bootstrap/key.pem");
  const cert = join(directory, "certs/bootstrap/cert.pem");
  try {
    await ensureBootstrapCertificate(directory, openssl ?? "/missing/openssl", files);
    const original = files.readText(key);
    const identity = new X509Certificate(files.readFile(cert));
    expect(identity.subject).toBe("CN=Menshen");
    expect(identity.publicKey.asymmetricKeyDetails?.namedCurve).toBe("prime256v1");
    expect(Date.parse(identity.validTo) - Date.parse(identity.validFrom)).toBe(3650 * 86400 * 1000);
    expect(files.mode(key)).toBe(0o600);
    await ensureBootstrapCertificate(directory, "/missing/openssl", files);
    expect(files.readText(key)).toBe(original);
    files.remove(cert);
    await Promise.resolve(expect(ensureBootstrapCertificate(directory, openssl ?? "/missing/openssl", files)).rejects.toThrow("Incomplete bootstrap identity"));
    expect(files.readText(key)).toBe(original);
    files.writeText(cert, "corrupt");
    await Promise.resolve(expect(ensureBootstrapCertificate(directory, openssl ?? "/missing/openssl", files)).rejects.toThrow());
  } finally { fixture.cleanup(); }
});

test("bootstrap refuses directory symlinks before opening or creating identity files", async () => {
  const fixture = createTestLayout();
  const { files } = fixture;
  const directory = fixture.config.dataDir;
  try {
    files.mkdir(join(directory, "certs"));
    unsafeSymlinkForTest(fixture.config.runDir, join(directory, "certs/bootstrap"));
    await Promise.resolve(expect(ensureBootstrapCertificate(directory, "/missing/openssl", files)).rejects.toThrow("symlink rejected"));
  } finally { fixture.cleanup(); }
});
