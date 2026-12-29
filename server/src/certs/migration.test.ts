import { expect, test } from "bun:test";
import { join } from "node:path";
import authSql from "../../migrations/0002_auth.sql" with { type: "text" };
import passkeysSql from "../../migrations/0007_passkeys.sql" with { type: "text" };
import clientCaSql from "../../migrations/0008_certificates_client_ca.sql" with { type: "text" };
import { openDatabase } from "../adapters/sqlite";
import { migrateCore } from "../main";
import { migrateNginx } from "../nginx/migration";
import { createTestLayout } from "../testing/fixtures";

function legacyFixture() {
  const layout = createTestLayout();
  const db = openDatabase(join(layout.config.dataDir, "upgrade.sqlite"), layout.files);
  db.migrate();
  db.migrate([{ name: "0002_auth.sql", sql: authSql }]);
  migrateNginx(db);
  db.migrate([{ name: "0007_passkeys.sql", sql: passkeysSql }]);
  db.execute("INSERT INTO dns_credentials VALUES (7, 'DNS', 'cloudflare', 'sealed', 1, 'created', 'updated')");
  db.execute(`INSERT INTO certificates VALUES (
    11, 'Existing ACME', 'acme', 'dns-01', 7, '["example.test"]', 'rsa4096', 'issued',
    '2026-01-01T00:00:00.000Z', '2030-01-01T00:00:00.000Z', 'Issuer', '42', ?, 'previous error',
    'attempt', 'next check', 'renewed', 2, 'created', 'updated', 'server')`, ["a".repeat(64)]);
  db.execute(`INSERT INTO certificates (id, name, provider, domain_names, key_type, status, owner_user_id, created_at, updated_at, kind)
    VALUES (12, 'Existing CA', 'custom', '[]', 'ec256', 'issued', 1, 'created', 'updated', 'client_ca')`);
  db.execute(`INSERT INTO proxy_hosts (id, domain_names, forward_scheme, forward_host, forward_port,
    certificate_id, client_ca_certificate_id, owner_user_id, created_at, updated_at)
    VALUES (9, '["example.test"]', 'http', '127.0.0.1', 8080, 11, 12, 2, 'created', 'updated')`);
  db.execute("INSERT INTO waf_exclusions VALUES (1, 9, 'path', '/health', 'Existing exclusion', 'created')");
  return { db, cleanup() { db.close(); layout.cleanup(); } };
}
const objects = (db: ReturnType<typeof openDatabase>) => db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('index','trigger') ORDER BY name");

test("0008 preserves populated certificate rows, indexes, foreign keys and security references", () => {
  const f = legacyFixture();
  try {
    const rows = f.db.query("SELECT * FROM certificates ORDER BY id");
    const indexesAndTriggers = objects(f.db);
    const foreignKeys = f.db.query("PRAGMA foreign_key_list(certificates)");
    const host = f.db.query("SELECT * FROM proxy_hosts");
    const exclusions = f.db.query("SELECT * FROM waf_exclusions");
    const exclusionForeignKeys = f.db.query("PRAGMA foreign_key_list(waf_exclusions)");
    migrateCore(f.db);
    expect(f.db.query("SELECT * FROM certificates ORDER BY id")).toEqual(rows);
    const after = objects(f.db);
    for (const object of indexesAndTriggers) expect(after).toContainEqual(object);
    expect(after.filter((object) => object.tbl_name === "certificates")).toEqual(indexesAndTriggers.filter((object) => object.tbl_name === "certificates"));
    expect(f.db.query("PRAGMA foreign_key_list(certificates)")).toEqual(foreignKeys);
    expect(f.db.query("PRAGMA foreign_key_list(waf_exclusions)")).toEqual(exclusionForeignKeys);
    expect(f.db.query("SELECT * FROM proxy_hosts")).toEqual(host);
    expect(f.db.query("SELECT * FROM waf_exclusions")).toEqual(exclusions);
    expect(f.db.query("PRAGMA foreign_keys")).toEqual([{ foreign_keys: 1 }]);
    expect(f.db.query("PRAGMA foreign_key_check")).toEqual([]);
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
    expect(() => f.db.execute("UPDATE certificates SET dns_credential_id = 999 WHERE id = 11")).toThrow();
    expect(() => f.db.execute("DELETE FROM dns_credentials WHERE id = 7")).toThrow();
    f.db.execute("DELETE FROM proxy_hosts WHERE id = 9");
    expect(f.db.query("SELECT * FROM waf_exclusions")).toEqual([]);
    const migrations = f.db.query("SELECT * FROM schema_migrations ORDER BY name");
    migrateCore(f.db);
    expect(f.db.query("SELECT * FROM schema_migrations ORDER BY name")).toEqual(migrations);
  } finally { f.cleanup(); }
});

test("0008 accepts null and the lego enum while preserving all other certificate constraints", () => {
  const f = legacyFixture();
  try {
    migrateCore(f.db);
    expect(f.db.query("PRAGMA table_info(certificates)").find(row => row.name === "key_type")?.notnull).toBe(0);
    for (const keyType of [null, "ec256", "ec384", "rsa2048", "rsa4096"]) {
      f.db.execute("UPDATE certificates SET key_type = ? WHERE id = 12", [keyType]);
      expect(f.db.query("SELECT key_type FROM certificates WHERE id = 12")[0]?.key_type).toBe(keyType);
    }
    for (const keyType of ["rsa3072", "ec521", "", "other"]) {
      expect(() => f.db.execute("UPDATE certificates SET key_type = ? WHERE id = 12", [keyType])).toThrow();
    }
    for (const sql of [
      "UPDATE certificates SET provider = 'other'", "UPDATE certificates SET challenge = 'other'",
      "UPDATE certificates SET domain_names = 'not json'", "UPDATE certificates SET status = 'other'",
      "UPDATE certificates SET kind = 'other'", "UPDATE certificates SET kind = NULL", "UPDATE certificates SET name = NULL",
    ]) expect(() => f.db.execute(sql)).toThrow();
    f.db.execute(`INSERT INTO certificates (name, provider, domain_names, key_type, status, owner_user_id, created_at, updated_at)
      VALUES ('Default kind', 'custom', '[]', 'ec256', 'pending', 1, 'created', 'updated')`);
    expect(f.db.query("SELECT kind FROM certificates WHERE name = 'Default kind'")[0]?.kind).toBe("server");
    expect(f.db.query("PRAGMA foreign_key_check")).toEqual([]);
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
  } finally { f.cleanup(); }
});

test("a failure after the rebuild rolls back the table, indexes, rows and migration inventory together", () => {
  const f = legacyFixture();
  try {
    const rows = f.db.query("SELECT * FROM certificates ORDER BY id");
    const indexesAndTriggers = objects(f.db);
    const migrations = f.db.query("SELECT * FROM schema_migrations ORDER BY name");
    expect(() => f.db.migrate([{ name: "0008_certificates_client_ca.sql", sql: clientCaSql + "\nSELECT * FROM missing_table;" }])).toThrow();
    expect(f.db.query("SELECT * FROM certificates ORDER BY id")).toEqual(rows);
    expect(objects(f.db)).toEqual(indexesAndTriggers);
    expect(f.db.query("SELECT * FROM schema_migrations ORDER BY name")).toEqual(migrations);
    expect(f.db.query("SELECT name FROM sqlite_master WHERE name = 'certificates_client_ca'")).toEqual([]);
    expect(() => f.db.execute("UPDATE certificates SET key_type = NULL WHERE id = 12")).toThrow();
    migrateCore(f.db);
    f.db.execute("UPDATE certificates SET key_type = NULL WHERE id = 12");
    expect(f.db.query("PRAGMA foreign_key_check")).toEqual([]);
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
  } finally { f.cleanup(); }
});
