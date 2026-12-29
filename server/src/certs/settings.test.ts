import { expect, test } from "bun:test";
import { join } from "node:path";
import { setupFixture } from "./testing/fixture";
import { unsafeSymlinkForTest } from "../testing/fixtures";

test("migration creates exact certificate columns, indexes, constrained DNS provider, JSON settings and defaults", () => {
  const f = setupFixture();
  try {
    f.db.migrate([{ name: "0003_certificates.sql", sql: "INVALID (already applied migration is ignored)" }]);
    expect(f.db.integrityCheck()).toBe(true);
    expect(f.db.query("PRAGMA table_info(certificates)").map((row) => row.name)).toEqual([
      "id", "name", "provider", "challenge", "dns_credential_id", "domain_names", "key_type", "status", "not_before", "not_after", "issuer", "serial",
      "fingerprint_sha256", "last_error", "last_attempt_at", "next_renewal_check_at", "renewed_at", "owner_user_id", "created_at", "updated_at", "kind"]);
    expect(f.db.query("PRAGMA index_list(certificates)").map((row) => row.name).sort()).toEqual(["certificates_next_renewal_check_at", "certificates_status"]);
    expect(f.settings.read()).toMatchObject({ directoryUrl: "https://acme-v02.api.letsencrypt.org/directory", keyType: "ec256", caBundlePath: null, profile: null });
    expect(() => f.db.execute("INSERT INTO dns_credentials VALUES (1, 'bad', 'unsupported', 'sealed', 1, 'now', 'now')")).toThrow();
  } finally { f.cleanup(); }
});
test("settings validate every read/write, reject unknown fields and confine CA bundles including symlinks", () => {
  const f = setupFixture();
  try {
    expect(() => f.settings.write({})).toThrow();
    expect(() => f.settings.write({ keyType: "rsa1024" })).toThrow();
    expect(() => f.settings.write({ email: "invalid" })).toThrow();
    expect(() => f.settings.write({ directoryUrl: "file:///etc/passwd" })).toThrow();
    expect(() => f.settings.write({ profile: "bad;profile" })).toThrow();
    expect(() => f.settings.write({ extra: "field" })).toThrow();
    for (const caBundlePath of ["/etc/passwd", "/data/../etc/passwd", "/data2/ca.pem", "/data//ca.pem", "/data/missing.pem"]) {
      expect(() => f.settings.write({ caBundlePath })).toThrow();
    }
    f.files.writeText(join(f.config.dataDir, "ca.pem"), "CA");
    expect(f.settings.write({ caBundlePath: "/data/ca.pem", profile: "shortlived", keyType: "ec384" })).toMatchObject({ caBundlePath: "/data/ca.pem", keyType: "ec384" });
    unsafeSymlinkForTest(join(f.config.dataDir, "ca.pem"), join(f.config.dataDir, "link.pem"));
    expect(() => f.settings.write({ caBundlePath: "/data/link.pem" })).toThrow("confined");
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'acme.key_type'", ['"invalid"']);
    expect(() => f.settings.read()).toThrow();
  } finally { f.cleanup(); }
});
