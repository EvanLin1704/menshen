import { Database, constants } from "bun:sqlite";
import { join } from "node:path";
import { assetPaths } from "../paths";
import { defaultFileSystem } from "./fs";
import type { FileSystem } from "./fs";

export type SqlValue = string | number | bigint | boolean | null | Uint8Array;
export interface Migration { name: string; sql: string }
export interface DatabaseConnection {
  execute(sql: string, values?: SqlValue[]): void;
  query<T extends object = Record<string, unknown>>(sql: string, values?: SqlValue[]): T[];
  migrate(source?: string | readonly Migration[]): void;
  backupTo(path: string): void;
  integrityCheck(): boolean;
  close(): void;
}

export function openReadOnlyDatabase(path: string, files: FileSystem = defaultFileSystem): Pick<DatabaseConnection, "query" | "close"> {
  const source = files.resolve(path, "read");
  if (!files.exists(source, "file")) throw new Error("Missing source database");
  if (files.exists(source + "-wal") && files.readFile(source + "-wal").length > 0) throw new Error("Checkpoint the source database before reading it");
  const db = new Database(`file:${encodeURI(source).replaceAll("?", "%3F").replaceAll("#", "%23")}?mode=ro&immutable=1`, constants.SQLITE_OPEN_READONLY | constants.SQLITE_OPEN_URI);
  db.exec("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;");
  return {
    query<T extends object>(sql: string, values: SqlValue[] = []) { return db.query<T, SqlValue[]>(sql).all(...values); },
    close() { db.close(); },
  };
}

export function openDatabase(path: string, files: FileSystem = defaultFileSystem): DatabaseConnection {
  const databasePath = files.resolve(path, "write");
  files.resolve(databasePath + "-wal", "write");
  files.resolve(databasePath + "-shm", "write");
  const db = new Database(databasePath, { create: true, strict: true });
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  return {
    execute(sql, values = []) { db.query(sql).run(...values); },
    query<T extends object>(sql: string, values: SqlValue[] = []) {
      return db.query<T, SqlValue[]>(sql).all(...values);
    },
    migrate(source = [{ name: "0001_init.sql", sql: files.readText(assetPaths.initialMigration) }]) {
      const migrations = typeof source === "string" ? files.list(source)
        .filter((name) => /^\d{4}_[a-z0-9_]+\.sql$/.test(name))
        .map((name) => ({ name, sql: files.readText(join(source, name)) })) : [...source];
      db.transaction(() => {
        db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)");
        for (const migration of migrations.sort((a, b) => a.name.localeCompare(b.name))) {
          if (db.query("SELECT name FROM schema_migrations WHERE name = ?").get(migration.name)) continue;
          db.exec(migration.sql);
          db.query("INSERT INTO schema_migrations VALUES (?, ?)").run(migration.name, new Date().toISOString());
        }
      }).immediate();
    },
    backupTo(destination) { db.query("VACUUM INTO ?").run(files.resolve(destination, "write")); },
    integrityCheck() {
      const rows = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").all();
      return rows.length === 1 && rows[0]?.integrity_check === "ok";
    },
    close() { db.close(); },
  };
}
