import { expect, test } from "bun:test";
import { join } from "node:path";
import intelSql from "../../migrations/0009_intel.sql" with { type: "text" };
import notificationsSql from "../../migrations/0010_notifications.sql" with { type: "text" };
import advisoryStatusSql from "../../migrations/0011_advisory_status.sql" with { type: "text" };
import alpineSourcesSql from "../../migrations/0012_alpine_sources.sql" with { type: "text" };
import { openDatabase } from "../adapters/sqlite";
import { migrateCore } from "../main";
import { createTestLayout } from "../testing/fixtures";

function legacyFixture() {
  const layout = createTestLayout(), db = openDatabase(join(layout.config.dataDir, "upgrade.sqlite"), layout.files);
  db.migrate();
  db.migrate([{ name: "0009_intel.sql", sql: intelSql }, { name: "0010_notifications.sql", sql: notificationsSql }]);
  for (const [index, status] of ["open", "fixed_in_image", "ignored"].entries()) db.execute(`INSERT INTO advisories
    (id, component, source, severity, cvss, summary, url, affected, fixed_version, published_at, seen_at, status, ignored_until, note)
    VALUES (?, 'nginx', 'nvd', 'high', 7.5, 'Existing summary', 'https://nginx.org/', '<1.30.6', '1.30.6', ?, ?, ?, ?, 'Operator note')`,
  [`CVE-2026-${12340 + index}`, "2026-10-29T00:00:00Z", "2026-10-30T00:00:00Z", status, status === "ignored" ? "2026-11-01T00:00:00Z" : null]);
  db.execute("INSERT INTO intel_sources(name,kind,url,etag,consecutive_failures) VALUES ('github.nginx','github_tags','https://api.github.com/repos/nginx/nginx/tags','known',2)");
  db.execute("INSERT INTO releases(component,version,seen_at,notified_at) VALUES ('nginx','1.30.7','seen','notified')");
  db.execute(`INSERT INTO notification_channels(kind,name,config,secret_enc,routing,created_at,updated_at) VALUES ('telegram','Existing','{}','sealed','{"host_down":"immediate","host_recovered":"immediate"}','created','updated')`);
  db.execute("INSERT INTO events(type,severity,key,title,created_at,last_seen_at) VALUES ('advisory','high','key','Existing event','created','seen')");
  db.execute("INSERT INTO outbox(channel_id,event_id,dedupe_key,payload,created_at) VALUES (1,1,'dedupe','{}','created')");
  return { db, cleanup() { db.close(); layout.cleanup(); } };
}
test("0011 upgrades populated 0009/0010 tables, preserves rows/notes/notification references and recreates both indexes", () => {
  const f = legacyFixture();
  try {
    const before = f.db.query("SELECT * FROM advisories ORDER BY id");
    const tables = ["intel_sources", "releases", "notification_channels", "events", "outbox"];
    const otherRows = tables.map((table) => f.db.query(`SELECT * FROM ${table}`));
    const indexes = f.db.query("SELECT name,sql FROM sqlite_master WHERE type='index' AND tbl_name='advisories' ORDER BY name");
    expect(() => f.db.execute("UPDATE advisories SET status='not_affected'")).toThrow();
    migrateCore(f.db);
    expect(f.db.query("SELECT * FROM advisories ORDER BY id")).toEqual(before);
    expect(tables.map((table) => f.db.query(`SELECT * FROM ${table}`))).toEqual(otherRows);
    expect(f.db.query("SELECT name,sql FROM sqlite_master WHERE type='index' AND tbl_name='advisories' ORDER BY name")).toEqual(indexes);
    f.db.execute("UPDATE advisories SET status='not_affected' WHERE id='CVE-2026-12340'");
    expect(f.db.query("SELECT status,note FROM advisories WHERE id='CVE-2026-12340'")).toEqual([{ status: "not_affected", note: "Operator note" }]);
    for (const sql of ["UPDATE advisories SET status='other'", "UPDATE advisories SET status=NULL", "UPDATE advisories SET severity='other'", "UPDATE advisories SET cvss=11"]) expect(() => f.db.execute(sql)).toThrow();
    const migrations = f.db.query("SELECT * FROM schema_migrations ORDER BY name");
    migrateCore(f.db); expect(f.db.query("SELECT * FROM schema_migrations ORDER BY name")).toEqual(migrations);
    expect(f.db.query("PRAGMA foreign_key_check")).toEqual([]);
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
  } finally { f.cleanup(); }
});
test("0011 failed rebuild rolls back rows, indexes, status constraint and migration inventory atomically", () => {
  const f = legacyFixture();
  try {
    const before = f.db.query("SELECT * FROM advisories ORDER BY id");
    const schema = f.db.query("SELECT * FROM sqlite_master WHERE tbl_name='advisories' ORDER BY name");
    const migrations = f.db.query("SELECT * FROM schema_migrations ORDER BY name");
    expect(() => f.db.migrate([{ name: "0011_advisory_status.sql", sql: advisoryStatusSql + "\nSELECT * FROM missing_table;" }])).toThrow();
    expect(f.db.query("SELECT * FROM advisories ORDER BY id")).toEqual(before);
    expect(f.db.query("SELECT * FROM sqlite_master WHERE tbl_name='advisories' ORDER BY name")).toEqual(schema);
    expect(f.db.query("SELECT * FROM schema_migrations ORDER BY name")).toEqual(migrations);
    expect(f.db.query("SELECT name FROM sqlite_master WHERE name='advisories_status'")).toEqual([]);
    expect(() => f.db.execute("UPDATE advisories SET status='not_affected'")).toThrow();
  } finally { f.cleanup(); }
});

function alpineLegacyFixture() {
  const f = legacyFixture();
  f.db.migrate([{ name: "0011_advisory_status.sql", sql: advisoryStatusSql }]);
  for (const [component, repo, version] of [["musl", "ifduyue/musl", "1.2.7"], ["libgcc", "gcc-mirror/gcc", "16.1.0"],
    ["libstdcxx", "gcc-mirror/gcc", "16.1.0"], ["ca-certificates", "alpinelinux/ca-certificates", "20261101"], ["tzdata", "eggert/tz", "2026f"]]) {
    f.db.execute("INSERT INTO intel_sources(name,kind,url,etag,last_status,consecutive_failures) VALUES (?,'github_tags',?,'old','ok',1)", [`github.${component}`, `https://api.github.com/repos/${repo}/tags?per_page=100`]);
    f.db.execute("INSERT INTO settings(key,value,updated_at) VALUES (?,'{}','old')", [`intel.source.github.${component}`]);
    for (const name of [component, `${component}-arm64`]) f.db.execute("INSERT INTO releases(component,version,url,is_newer,seen_at,notified_at) VALUES (?,?,?,1,'seen','notified')",
      [name ?? "", version ?? "", `https://github.com/${repo}/tree/${version}`]);
  }
  f.db.execute("INSERT INTO releases(component,version,url,seen_at) VALUES ('musl','1.2.6-r3','https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz','seen')");
  return f;
}
test("0012 widens source kinds, preserves healthy sources, notifications and unrelated releases, and removes all retired rows/caches", () => {
  const f = alpineLegacyFixture();
  try {
    const tables = ["advisories", "notification_channels", "events", "outbox"];
    const otherRows = tables.map((table) => f.db.query(`SELECT * FROM ${table}`));
    const healthy = f.db.query("SELECT * FROM intel_sources WHERE name='github.nginx'");
    expect(() => f.db.execute("INSERT INTO intel_sources(name,kind,url) VALUES ('alpine.main.x86_64','alpine_apkindex','https://dl-cdn.alpinelinux.org/')")).toThrow();
    migrateCore(f.db);
    expect(f.db.query("SELECT * FROM intel_sources")).toEqual(healthy);
    expect(f.db.query("SELECT key FROM settings WHERE key LIKE 'intel.source.github.%'")).toEqual([]);
    expect(f.db.query("SELECT component,version,notified_at FROM releases ORDER BY component")).toEqual([
      { component: "musl", version: "1.2.6-r3", notified_at: null }, { component: "nginx", version: "1.30.7", notified_at: "notified" },
    ]);
    expect(tables.map((table) => f.db.query(`SELECT * FROM ${table}`))).toEqual(otherRows);
    f.db.execute("INSERT INTO intel_sources(name,kind,url) VALUES ('alpine.main.x86_64','alpine_apkindex','https://dl-cdn.alpinelinux.org/')");
    for (const update of ["kind='invalid'", "last_status='skipped'", "consecutive_failures=-1", "url=NULL"]) {
      expect(() => f.db.execute(`UPDATE intel_sources SET ${update}`)).toThrow();
    }
    const migrations = f.db.query("SELECT * FROM schema_migrations ORDER BY name");
    migrateCore(f.db); expect(f.db.query("SELECT * FROM schema_migrations ORDER BY name")).toEqual(migrations);
    expect(f.db.query("PRAGMA foreign_key_check")).toEqual([]);
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
  } finally { f.cleanup(); }
});
test("0012 failure rolls back the source rebuild, cleanup and migration inventory together", () => {
  const f = alpineLegacyFixture();
  try {
    const tables = ["intel_sources", "releases", "settings", "schema_migrations"];
    const before = tables.map((table) => f.db.query(`SELECT * FROM ${table}`));
    const schema = f.db.query("SELECT * FROM sqlite_master WHERE tbl_name='intel_sources' ORDER BY name");
    expect(() => f.db.migrate([{ name: "0012_alpine_sources.sql", sql: alpineSourcesSql + "\nSELECT * FROM missing_table;" }])).toThrow();
    expect(tables.map((table) => f.db.query(`SELECT * FROM ${table}`))).toEqual(before);
    expect(f.db.query("SELECT * FROM sqlite_master WHERE tbl_name='intel_sources' ORDER BY name")).toEqual(schema);
    expect(f.db.query("SELECT name FROM sqlite_master WHERE name='intel_sources_alpine'")).toEqual([]);
  } finally { f.cleanup(); }
});
