import { hostname } from "node:os";
import { dirname, join } from "node:path";
import { BACKUP_MAX_BYTES, BackupManifestSchema, BackupMigrationsSchema, BackupPassphraseSchema, z } from "@npc/shared";
import type { BackupManifest } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { Logger } from "../adapters/logger";
import { openReadOnlyDatabase } from "../adapters/sqlite";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Cscli } from "../crowdsec/cscli";
import { CHECK_GENERATION } from "../nginx/reconciler";
import { APP_VERSION } from "../version";
import { BACKUP_MIGRATIONS } from "./migrations";
import { decode, digest, encode, INVALID_BACKUP, MANIFEST_MAX_BYTES, validateFiles } from "./format";
import { archiveName, dataName, directory } from "./paths";

interface StorageDependencies { files: FileSystem; dataDir: string; logger: Logger; now: () => Date; migrations?: readonly string[] }
const allowlistsPending = ".restore-allowlists.json";
const fixedTargets = ["npc.sqlite", "npc.sqlite-wal", "npc.sqlite-shm", "npc.sqlite-journal", "keys/master.key", allowlistsPending,
  "certs", "trusted-proxies", "crowdsec/online_api_credentials.yaml", "crowdsec/local_api_credentials.yaml"];
const targetAllowed = (path: string) => fixedTargets.includes(path) ||
  (/^acme\/[^/]+$/.test(path) && path !== "acme/webroot" && !["acme/.", "acme/.."].includes(path)) || /^geoip\/[^/]+\.mmdb$/.test(path);
const JournalSchema = z.strictObject({
  previous: z.string().max(150).regex(/^backups\/pre-restore-[a-zA-Z0-9.-]+$/),
  targets: z.array(z.strictObject({ path: z.string().max(400).refine((path) => !/[\\\0]/.test(path) && targetAllowed(path)),
    previous: z.boolean(), replacement: z.boolean() })).max(20000),
});
type Journal = z.infer<typeof JournalSchema>;

function compatible(manifest: BackupManifest, migrations: readonly string[]): void {
  if (!manifest.migrations.length || manifest.migrations.length > migrations.length ||
    manifest.migrations.some((name, i) => name !== migrations.at(i))) throw new Error(INVALID_BACKUP);
  const names = new Set(manifest.files.map((file) => dataName(file.name)));
  if (!names.has("npc.sqlite") || !names.has("keys/master.key")) throw new Error(INVALID_BACKUP);
}
function checkDatabase(path: string, files: FileSystem): string[] {
  const db = openReadOnlyDatabase(path, files);
  try {
    const result = db.query<{ integrity_check: string }>("PRAGMA integrity_check");
    if (result.length !== 1 || result[0]?.integrity_check !== "ok") throw new Error(INVALID_BACKUP);
    return BackupMigrationsSchema.parse(db.query<{ name: string }>("SELECT name FROM schema_migrations ORDER BY name").map((row) => row.name));
  } finally { db.close(); }
}
function checkPayload(root: string, manifest: BackupManifest, files: FileSystem): void {
  const master = files.readText(join(root, "keys/master.key")).trim();
  if (!/^[A-Za-z0-9+/]{43}=$/.test(master) || Buffer.from(master, "base64").length !== 32) throw new Error(INVALID_BACKUP);
  if (JSON.stringify(checkDatabase(join(root, "npc.sqlite"), files)) !== JSON.stringify(manifest.migrations)) throw new Error(INVALID_BACKUP);
}
function atomicText(files: FileSystem, path: string, text: string): void {
  files.writeText(`${path}.tmp`, text, true); files.rename(`${path}.tmp`, path);
}

export function createBackupStorage(deps: StorageDependencies) {
  const { files, dataDir, logger, now } = deps, migrations = deps.migrations ?? BACKUP_MIGRATIONS;
  const pending = join(dataDir, ".restore-pending"), payload = join(pending, "files"), marker = join(pending, "complete");
  const readManifest = () => {
    const path = join(pending, "manifest.json");
    if (files.fileSize(path) > MANIFEST_MAX_BYTES) throw new Error(INVALID_BACKUP);
    const manifest = BackupManifestSchema.parse(JSON.parse(files.readText(path)) as unknown); compatible(manifest, migrations);
    const expected = new Set(manifest.files.map((file) => dataName(file.name)));
    let visited = 0;
    const inspect = (root: string, prefix = "") => {
      for (const child of files.list(root)) {
        if (++visited > 20000) throw new Error(INVALID_BACKUP);
        const relative = prefix + child, path = join(root, child);
        if (relative === allowlistsPending) continue;
        archiveName(relative);
        if (directory(files, path)) inspect(path, `${relative}/`);
        else if (!expected.delete(relative)) throw new Error(INVALID_BACKUP);
      }
    };
    inspect(payload);
    if (expected.size) throw new Error(INVALID_BACKUP);
    const sidecar = join(payload, allowlistsPending);
    if (files.fileSize(sidecar) > MANIFEST_MAX_BYTES || files.readText(sidecar) !== JSON.stringify(manifest)) throw new Error(INVALID_BACKUP);
    let total = 0;
    const entries = new Map<string, Buffer>();
    for (const file of manifest.files) {
      const path = join(payload, dataName(file.name)); total += file.bytes;
      if (total > BACKUP_MAX_BYTES || files.fileSize(path) !== file.bytes) throw new Error(INVALID_BACKUP);
      entries.set(file.name, files.readFile(path));
    }
    validateFiles(manifest, entries); checkPayload(payload, manifest, files);
    return manifest;
  };
  const targets = (): string[] => {
    const result = new Set(fixedTargets);
    for (const root of [dataDir, payload]) for (const group of ["acme", "geoip"]) {
      const path = join(root, group);
      if (!files.exists(path)) continue;
      for (const child of files.list(path)) {
        const name = `${group}/${child}`;
        if (targetAllowed(name)) result.add(name);
        if (result.size > 20000) throw new Error(INVALID_BACKUP);
      }
    }
    return [...result].sort();
  };
  const rollback = (journal: Journal) => {
    for (const target of [...journal.targets].reverse()) {
      const live = join(dataDir, target.path), old = join(dataDir, journal.previous, target.path), staged = join(payload, target.path);
      const movedOld = files.exists(old);
      if ((movedOld || !target.previous) && target.replacement && !files.exists(staged) && files.exists(live)) {
        files.mkdir(dirname(staged)); files.rename(live, staged);
      }
      if (movedOld) { files.mkdir(dirname(live)); files.rename(old, live); }
    }
  };
  return {
    async stage(bytes: Uint8Array, passphrase: string, reauthorize: () => Promise<void> = () => Promise.resolve()): Promise<BackupManifest> {
      const decoded = await decode(bytes, passphrase);
      try { compatible(decoded.manifest, migrations); } catch { throw new Error(INVALID_BACKUP); }
      await reauthorize();
      if (files.exists(pending)) throw new Error("A restore is already pending");
      files.mkdir(payload);
      try {
        for (const [name, bytes] of decoded.files) {
          const path = join(payload, dataName(name)); files.mkdir(dirname(path)); files.writeFile(path, bytes, true);
        }
        checkPayload(payload, decoded.manifest, files);
        files.writeText(join(payload, allowlistsPending), JSON.stringify(decoded.manifest), true);
        atomicText(files, join(pending, "manifest.json"), JSON.stringify(decoded.manifest));
        atomicText(files, marker, "1\n");
        return decoded.manifest;
      } catch {
        files.remove(pending, true); throw new Error(INVALID_BACKUP);
      }
    },
    applyPending(): BackupManifest | null {
      if (!files.exists(pending)) return null;
      if (!files.exists(marker, "file")) {
        files.remove(pending, true); logger.warn("Discarded incomplete restore staging directory"); return null;
      }
      let journal: Journal | undefined, recovering = false;
      try {
        const journalPath = join(pending, "apply.json");
        if (files.exists(journalPath)) {
          recovering = true;
          if (files.fileSize(journalPath) > 8 * 1024 * 1024) throw new Error(INVALID_BACKUP);
          journal = JournalSchema.parse(JSON.parse(files.readText(journalPath)) as unknown);
          rollback(journal);
          throw new Error("Interrupted restore rolled back");
        }
        const manifest = readManifest();
        files.mkdir(join(dataDir, "backups"));
        const previous = files.temporaryDirectory(join(dataDir, "backups", `pre-restore-${now().toISOString().replaceAll(":", "-")}-`));
        journal = { previous: previous.slice(dataDir.length + 1), targets: targets().map((path) => ({ path,
          previous: files.exists(join(dataDir, path)), replacement: files.exists(join(payload, path)) })) };
        atomicText(files, journalPath, JSON.stringify(journal));
        for (const target of journal.targets) {
          const live = join(dataDir, target.path), old = join(previous, target.path), staged = join(payload, target.path);
          if (target.previous) { files.mkdir(dirname(old)); files.rename(live, old); }
          if (target.replacement) { files.mkdir(dirname(live)); files.rename(staged, live); }
        }
        files.remove(marker);
        try { files.remove(pending, true); } catch { logger.warn("Restore applied; staging cleanup deferred to next boot"); }
        return manifest;
      } catch {
        if (recovering && !journal) {
          logger.error("Restore journal is invalid; recovery files retained; startup stopped");
          throw new Error("Restore recovery requires operator attention");
        }
        try {
          if (journal) rollback(journal);
          files.mkdir(join(dataDir, "backups"));
          const failed = files.temporaryDirectory(join(dataDir, "backups", "failed-restore-"));
          files.rename(pending, join(failed, "staging"));
        } catch {
          logger.error("Restore apply failed; recovery files retained; startup stopped");
          throw new Error("Restore recovery requires operator attention");
        }
        logger.error("Restore apply failed; previous data retained"); return null;
      }
    },
  };
}

export function createBackupService(deps: StorageDependencies & { db: DatabaseConnection; cscli: Pick<Cscli, "allowlistsList">; hostname?: () => string }) {
  const { files, dataDir, db, cscli, now } = deps;
  return { ...createBackupStorage(deps),
    async create(passphrase: string): Promise<{ bytes: Buffer; manifest: BackupManifest }> {
      BackupPassphraseSchema.parse(passphrase);
      const lists = await cscli.allowlistsList();
      const allowlists = lists.map((list) => ({ name: list.name, description: list.description ?? "", entries: (list.items ?? []).map((entry) => ({
        value: entry.value, comment: entry.description ?? "", expiresAt: !entry.expiration || entry.expiration.startsWith("0001-") ? null : new Date(entry.expiration).toISOString(),
      })) }));
      const temporary = files.temporaryDirectory(join(dataDir, ".backup-"));
      try {
        const snapshot = join(temporary, "npc.sqlite"); db.backupTo(snapshot);
        const entries = new Map<string, Buffer>(); let size = 0, visited = 0;
        const add = (name: string, path: string) => {
          size += files.fileSize(path);
          if (size > BACKUP_MAX_BYTES || entries.size >= 10000) throw new Error(INVALID_BACKUP);
          entries.set(archiveName(name), files.readFile(path));
        };
        const walk = (name: string) => {
          if (++visited > 20000) throw new Error(INVALID_BACKUP);
          if (name === "acme/webroot") return;
          archiveName(name);
          const path = join(dataDir, name);
          if (directory(files, path)) for (const child of files.list(path).sort()) walk(`${name}/${child}`);
          else add(name, path);
        };
        add("npc.sqlite", snapshot); add("keys/master.key", join(dataDir, "keys/master.key"));
        for (const name of ["certs", "acme", "trusted-proxies"]) if (files.exists(join(dataDir, name))) walk(name);
        if (files.exists(join(dataDir, "geoip"))) for (const name of files.list(join(dataDir, "geoip")).sort()) {
          if (name.endsWith(".mmdb")) add(`geoip/${name}`, join(dataDir, "geoip", name));
        }
        const online = join(dataDir, "crowdsec", "online_api_credentials.yaml");
        if (files.exists(online)) add("crowdsec/online_api_credentials.yaml", online);
        const manifest = BackupManifestSchema.parse({ formatVersion: 1, appVersion: APP_VERSION, createdAt: now().toISOString(),
          hostname: (deps.hostname ?? hostname)(), migrations: checkDatabase(snapshot, files), allowlists,
          files: [...entries].map(([name, bytes]) => ({ name, bytes: bytes.length, sha256: digest(bytes) })) });
        compatible(manifest, deps.migrations ?? BACKUP_MIGRATIONS);
        return { manifest, bytes: await encode(manifest, entries, passphrase) };
      } finally { files.remove(temporary, true); }
    },
  };
}
export type BackupService = ReturnType<typeof createBackupService>;

export async function restoreAllowlists(manifest: BackupManifest, cscli: Pick<Cscli, "allowlistsList" | "allowlistsCreate" | "allowlistsAdd">, now: () => Date): Promise<void> {
  const existing = new Map((await cscli.allowlistsList()).map((list) => [list.name, new Set((list.items ?? []).map((entry) => entry.value))]));
  for (const list of manifest.allowlists) {
    if (!existing.has(list.name)) { await cscli.allowlistsCreate(list.name, list.description); existing.set(list.name, new Set()); }
    const values = existing.get(list.name)!;
    for (const entry of list.entries) {
      if (values.has(entry.value)) continue;
      const seconds = entry.expiresAt === null ? undefined : Math.floor((Date.parse(entry.expiresAt) - now().getTime()) / 1000);
      if (seconds !== undefined && seconds < 1) continue;
      await cscli.allowlistsAdd(list.name, entry.value, entry.comment, seconds === undefined ? undefined : `${seconds}s`);
      values.add(entry.value);
    }
  }
}

export async function restorePendingAllowlists(deps: Pick<StorageDependencies, "files" | "dataDir" | "now"> & {
  cscli: Pick<Cscli, "allowlistsList" | "allowlistsCreate" | "allowlistsAdd">;
}): Promise<void> {
  const path = join(deps.dataDir, allowlistsPending);
  if (!deps.files.exists(path)) return;
  if (deps.files.fileSize(path) > MANIFEST_MAX_BYTES) throw new Error(INVALID_BACKUP);
  const manifest = BackupManifestSchema.parse(JSON.parse(deps.files.readText(path)) as unknown);
  await restoreAllowlists(manifest, deps.cscli, deps.now);
  deps.files.remove(path);
}

export function prepareRestoredRuntime(deps: Pick<StorageDependencies, "files" | "dataDir"> & { db: DatabaseConnection }): void {
  const { db, files, dataDir } = deps;
  if (!files.exists(join(dataDir, allowlistsPending))) return;
  db.execute("UPDATE settings SET value = 'null' WHERE key = 'security.bouncer_key_enc'");
  const root = join(dataDir, "nginx"); let maximum = 0;
  if (files.exists(root)) for (const name of files.list(root)) {
    const match = /^gen-([1-9][0-9]*)$/.exec(name), id = Number(match?.[1]);
    if (Number.isSafeInteger(id) && id !== CHECK_GENERATION) maximum = Math.max(maximum, id);
  }
  if (!maximum) return;
  db.execute("INSERT INTO sqlite_sequence (name, seq) SELECT 'config_generations', ? WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'config_generations')", [maximum]);
  db.execute("UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = 'config_generations'", [maximum]);
}
