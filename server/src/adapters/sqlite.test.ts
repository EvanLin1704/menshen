import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { createFileSystem } from "./fs";
import { openDatabase, openReadOnlyDatabase } from "./sqlite";
test("immutable read-only database reads with no sidecars and refuses writes/missing files", () => {
  const f = createTestLayout(), path = join(f.config.dataDir, "source.sqlite");
  try {
    const write = openDatabase(path, f.files); write.execute("CREATE TABLE item(id INTEGER)"); write.execute("INSERT INTO item VALUES (1)"); write.close();
    const files = createFileSystem({ writable: [], readOnlyFiles: [], readOnlyDirectories: [f.config.dataDir] });
    const before = files.readFile(path), db = openReadOnlyDatabase(path, files);
    try {
      expect(db.query("SELECT * FROM item")).toEqual([{ id: 1 }]);
      expect(() => db.query("INSERT INTO item VALUES (2) RETURNING id")).toThrow();
    } finally { db.close(); }
    expect(files.readFile(path)).toEqual(before);
    expect(files.list(f.config.dataDir)).toEqual(["source.sqlite"]);
    expect(() => openReadOnlyDatabase(join(f.config.dataDir, "missing.sqlite"), files)).toThrow();
  } finally { f.cleanup(); }
});

test("a migration whose later statement fails is rolled back entirely and not recorded", () => {
  const layout = createTestLayout();
  try {
    const db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files);
    db.migrate([{ name: "0001_init.sql", sql: "CREATE TABLE kv (k TEXT PRIMARY KEY); INSERT INTO kv VALUES ('a');" }]);
    expect(() => db.migrate([{ name: "0002_bad.sql", sql: "CREATE TABLE extra (x INTEGER); INSERT INTO kv VALUES ('a'); INSERT INTO kv VALUES ('b');" }])).toThrow();
    expect(db.query<{ name: string }>("SELECT name FROM schema_migrations ORDER BY name").map((row) => row.name)).toEqual(["0001_init.sql"]);
    expect(db.query<{ k: string }>("SELECT k FROM kv").map((row) => row.k)).toEqual(["a"]);
    expect(db.query("SELECT name FROM sqlite_master WHERE name = 'extra'")).toEqual([]);
    db.close();
  } finally { layout.cleanup(); }
});
