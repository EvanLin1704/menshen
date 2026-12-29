import { dirname, join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { loadOrCreateMasterKey } from "../adapters/secrets";
import { createLogger } from "../adapters/logger";
import { migrateCore } from "../main";
import { createBackupService } from "./service";

export const passphrase = "test backup passphrase 123";
export function backupFixture() {
  const layout = createTestLayout(), { files, config } = layout;
  const db = openDatabase(join(config.dataDir, "npc.sqlite"), files);
  migrateCore(db);
  loadOrCreateMasterKey(config.dataDir, files);
  const logs: string[] = [], logger = createLogger("backup-test", (line) => logs.push(line));
  const now = () => new Date("2026-11-02T12:34:00.000Z");
  const lists = [{ name: "office", description: "Office", created_at: now().toISOString(), items: [
    { value: "192.0.2.1", description: "Admin", created_at: now().toISOString(), expiration: "0001-01-01T00:00:00Z" },
  ] }];
  const deps = { files, dataDir: config.dataDir, db, logger, now, cscli: { allowlistsList: () => Promise.resolve(lists) }, hostname: () => "npc-test" };
  const write = (name: string, content: string) => { const path = join(config.dataDir, name); files.mkdir(dirname(path)); files.writeText(path, content); };
  const read = (name: string) => files.readText(join(config.dataDir, name));
  let closed = false;
  const close = () => { if (!closed) { db.close(); closed = true; } };
  return { ...layout, db, deps, now, logs, lists, write, read, close, service: createBackupService(deps), cleanup() { close(); layout.cleanup(); } };
}
