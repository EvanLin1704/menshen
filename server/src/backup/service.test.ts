import { rejects } from "node:assert/strict";
import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { createSecretBox } from "../adapters/secrets";
import { openDatabase } from "../adapters/sqlite";
import { unsafeSymlinkForTest } from "../testing/fixtures";
import { createBackupService, createBackupStorage, prepareRestoredRuntime, restoreAllowlists, restorePendingAllowlists } from "./service";
import { decode, digest, encode, INVALID_BACKUP } from "./format";
import { archiveName, dataName } from "./paths";
import { BACKUP_MIGRATIONS } from "./migrations";
import { backupFixture, passphrase } from "./testing";

const fixtures: ReturnType<typeof backupFixture>[] = [];
const fixture = () => { const f = backupFixture(); fixtures.push(f); return f; };
afterEach(() => { for (const f of fixtures.splice(0)) f.cleanup(); });
describe("backup collection and restore", () => {
  test("collects exactly D-P4-3, a consistent database and a usable master key", async () => {
    const f = fixture();
    f.db.execute(`INSERT INTO proxy_hosts(domain_names,forward_scheme,forward_host,forward_port,owner_user_id,created_at,updated_at,
      waf_paranoia_level,waf_disabled_categories,waf_anomaly_threshold) VALUES ('["w3.test"]','http','localhost',80,1,?,?,3,'["sqli"]',10)`, [f.now().toISOString(), f.now().toISOString()]);
    f.db.execute(`INSERT INTO waf_exclusions(proxy_host_id,kind,value,note,created_at) VALUES (1,'target','{"ruleId":"941100","target":"ARGS:comment"}','W3',?)`, [f.now().toISOString()]);
    f.db.execute("INSERT INTO streams(incoming_port,forwarding_host,forwarding_port,tcp_forwarding,udp_forwarding,owner_user_id,created_at,updated_at,allowed_sources,crowdsec_bans,geo_mode,geo_countries) VALUES (19022,'localhost',22,1,1,1,?,?,'[\"::1\"]',0,'allow','[\"TW\"]')", [f.now().toISOString(), f.now().toISOString()]);
    const included = ["certs/1/privkey.pem", "certs/bootstrap/cert.pem", "acme/accounts/ca/Admin@example.test/keys/Admin.key",
      "acme/certificates/_.example.test.key", "trusted-proxies/cloudflare.json", "geoip/dbip-country-lite.mmdb",
      "crowdsec/online_api_credentials.yaml"];
    const excluded = ["acme/webroot/challenge", "geoip/edition.json", "crowdsec/data/crowdsec.db", "crowdsec/local_api_credentials.yaml",
      "crowdsec/hub/item", "logs/access.log", "nginx/generations/1/nginx.conf", "backups/old.sqlite"];
    for (const name of [...included, ...excluded]) f.write(name, name);
    const key = Buffer.from(f.read("keys/master.key").trim(), "base64"), secret = createSecretBox(key).seal("notification-token", "test");
    f.db.execute("INSERT INTO settings (key, value, updated_at) VALUES ('backup-test', ?, ?)", [secret, f.now().toISOString()]);
    const created = await f.service.create(passphrase), decoded = await decode(created.bytes, passphrase);
    expect(decoded.manifest.migrations).toEqual([...BACKUP_MIGRATIONS]);
    expect([...decoded.files.keys()].map(dataName).sort()).toEqual(["npc.sqlite", "keys/master.key", ...included].sort());
    expect(decoded.manifest.allowlists[0]?.entries[0]?.expiresAt).toBeNull();
    expect(f.files.list(f.config.dataDir).some((name) => name.startsWith(".backup-"))).toBe(false);
    f.close();
    f.write("certs/stale/key.pem", "stale"); f.write("keys/master.key", Buffer.alloc(32, 9).toString("base64"));
    await f.service.stage(created.bytes, passphrase);
    const result = f.service.applyPending(); expect(result).toEqual(created.manifest);
    expect(f.read("acme/accounts/ca/Admin@example.test/keys/Admin.key")).toBe(included[2]!);
    expect(f.read("acme/webroot/challenge")).toBe("acme/webroot/challenge");
    expect(f.files.exists(join(f.config.dataDir, "certs/stale"))).toBe(false);
    for (const name of excluded.filter((name) => name !== "crowdsec/local_api_credentials.yaml")) expect(f.read(name)).toBe(name);
    expect(f.files.exists(join(f.config.dataDir, "crowdsec/local_api_credentials.yaml"))).toBe(false);
    const restored = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
    try {
      const value = restored.query<{ value: string }>("SELECT value FROM settings WHERE key = 'backup-test'")[0]!.value;
      expect(createSecretBox(Buffer.from(f.read("keys/master.key").trim(), "base64")).open(value, "test")).toBe("notification-token");
      expect(restored.query("SELECT allowed_sources, crowdsec_bans, geo_mode, geo_countries FROM streams"))
        .toEqual([{ allowed_sources: '["::1"]', crowdsec_bans: 0, geo_mode: "allow", geo_countries: '["TW"]' }]);
      expect(restored.query("SELECT waf_paranoia_level,waf_disabled_categories,waf_anomaly_threshold FROM proxy_hosts"))
        .toEqual([{ waf_paranoia_level: 3, waf_disabled_categories: '["sqli"]', waf_anomaly_threshold: 10 }]);
      expect(restored.query("SELECT kind,value,note FROM waf_exclusions"))
        .toEqual([{ kind: "target", value: '{"ruleId":"941100","target":"ARGS:comment"}', note: "W3" }]);
    } finally { restored.close(); }
    const previous = f.files.list(join(f.config.dataDir, "backups")).find((name) => name.startsWith("pre-restore-"))!;
    expect(f.read(`backups/${previous}/certs/stale/key.pem`)).toBe("stale");
    expect(f.read(`backups/${previous}/crowdsec/local_api_credentials.yaml`)).toBe("crowdsec/local_api_credentials.yaml");
    expect(f.service.applyPending()).toBeNull();
  });
  test("incomplete stage is discarded and logged without altering current data", () => {
    const f = fixture(); f.write(".restore-pending/files/keys/master.key", "partial");
    const before = f.read("keys/master.key"); expect(f.service.applyPending()).toBeNull();
    expect(f.read("keys/master.key")).toBe(before); expect(f.logs.join()).toContain("incomplete restore");
    expect(f.files.exists(join(f.config.dataDir, ".restore-pending"))).toBe(false);
  });
  test("an injected apply failure rolls all moved files and WAL/SHM back", async () => {
    const f = fixture(); f.write("certs/1/key.pem", "backup key"); const created = await f.service.create(passphrase); f.close();
    f.write("certs/1/key.pem", "live key"); f.write("npc.sqlite-wal", "old wal"); f.write("npc.sqlite-shm", "old shm");
    const oldDb = f.files.readFile(join(f.config.dataDir, "npc.sqlite"));
    await f.service.stage(created.bytes, passphrase);
    let injected = false;
    const faulty = { ...f.files, rename(source: string, destination: string) {
      if (!injected && source.endsWith(".restore-pending/files/npc.sqlite")) { injected = true; throw new Error("Injected disk failure"); }
      f.files.rename(source, destination);
    } };
    expect(createBackupStorage({ ...f.deps, files: faulty }).applyPending()).toBeNull();
    expect(injected).toBe(true); expect(f.read("certs/1/key.pem")).toBe("live key");
    expect(f.files.readFile(join(f.config.dataDir, "npc.sqlite"))).toEqual(oldDb);
    expect(f.read("npc.sqlite-wal")).toBe("old wal"); expect(f.read("npc.sqlite-shm")).toBe("old shm");
    expect(f.logs.filter((line) => line.includes('"level":"error"'))).toHaveLength(1);
    expect(f.files.list(join(f.config.dataDir, "backups")).some((name) => name.startsWith("failed-restore-"))).toBe(true);
  });
  test("rejects future/nonprefix migrations, unexpected paths, invalid SQLite and tampered staging before touching live data", async () => {
    const f = fixture(), created = await f.service.create(passphrase), decoded = await decode(created.bytes, passphrase);
    for (const migrations of [[...BACKUP_MIGRATIONS, "0012_future.sql"], ["0002_auth.sql"]]) {
      await rejects(f.service.stage(await encode({ ...decoded.manifest, migrations }, decoded.files, passphrase), passphrase), { message: INVALID_BACKUP });
    }
    const entries = new Map(decoded.files); entries.set("logs/private", Buffer.from("x"));
    const unexpected = { ...decoded.manifest, files: [...decoded.manifest.files, { name: "logs/private", bytes: 1, sha256: digest(Buffer.from("x")) }] };
    await rejects(f.service.stage(await encode(unexpected, entries, passphrase), passphrase), { message: INVALID_BACKUP });
    entries.delete("logs/private"); entries.set("npc.sqlite", Buffer.from("bad sqlite"));
    const corrupt = { ...decoded.manifest, files: decoded.manifest.files.map((file) => file.name === "npc.sqlite" ? { ...file, bytes: 10, sha256: digest(Buffer.from("bad sqlite")) } : file) };
    await rejects(f.service.stage(await encode(corrupt, entries, passphrase), passphrase), { message: INVALID_BACKUP });
    expect(f.files.exists(join(f.config.dataDir, ".restore-pending"))).toBe(false);
    await f.service.stage(created.bytes, passphrase); f.write(".restore-pending/files/keys/master.key", "tampered");
    const before = f.read("keys/master.key"); expect(f.service.applyPending()).toBeNull(); expect(f.read("keys/master.key")).toBe(before);
  }, 30_000);
  test("stage reauthorizes after crypto and writes completion only after every file", async () => {
    const f = fixture(), created = await f.service.create(passphrase);
    await rejects(f.service.stage(created.bytes, passphrase, () => Promise.reject(new Error("revoked"))), /revoked/);
    expect(f.files.exists(join(f.config.dataDir, ".restore-pending"))).toBe(false);
    const operations: string[] = [];
    const recorded = { ...f.files, rename(source: string, destination: string) { operations.push(destination); f.files.rename(source, destination); } };
    await createBackupStorage({ ...f.deps, files: recorded }).stage(created.bytes, passphrase);
    expect(operations.at(-1)).toBe(join(f.config.dataDir, ".restore-pending/complete"));
    await rejects(f.service.stage(created.bytes, passphrase), /already pending/);
  });
  test("refuses symlinks and cleans up temporary snapshots when collection fails", async () => {
    const f = fixture(); f.files.mkdir(join(f.config.dataDir, "certs"));
    unsafeSymlinkForTest("/etc/passwd", join(f.config.dataDir, "certs/escape"));
    await rejects(f.service.create(passphrase), /symlink/);
    expect(f.files.list(f.config.dataDir).some((name) => name.startsWith(".backup-"))).toBe(false);
  });
  test("allowlist import skips existing/expired entries and uses remaining TTL", async () => {
    const f = fixture(), { manifest } = await f.service.create(passphrase);
    manifest.allowlists.push({ name: "remote", description: "Remote", entries: [
      { value: "192.0.2.2", comment: "Temporary", expiresAt: "2026-11-02T12:35:00.000Z" },
      { value: "192.0.2.3", comment: "Expired", expiresAt: "2026-11-02T12:33:00.000Z" },
    ] });
    const calls: unknown[] = [];
    const cscli = { allowlistsList: () => Promise.resolve(f.lists),
      allowlistsCreate: (name: string, description: string) => { calls.push([name, description]); f.lists.push({ name, description, created_at: f.now().toISOString(), items: [] }); return Promise.resolve(); },
      allowlistsAdd: (name: string, value: string, comment?: string, expiry?: string) => {
        calls.push([name, value, comment, expiry]); f.lists.find((list) => list.name === name)!.items.push({ value, description: comment ?? "", expiration: "", created_at: f.now().toISOString() }); return Promise.resolve();
      } };
    await restoreAllowlists(manifest, cscli, f.now); await restoreAllowlists(manifest, cscli, f.now);
    expect(calls).toEqual([["remote", "Remote"], ["remote", "192.0.2.2", "Temporary", "60s"]]);
  });
  test("an older migration prefix restores on a newer build", async () => {
    const f = fixture(); const extended = [...BACKUP_MIGRATIONS, "0012_future.sql"];
    const service = createBackupService({ ...f.deps, migrations: extended });
    const created = await f.service.create(passphrase); await service.stage(created.bytes, passphrase); f.close();
    expect(service.applyPending()?.migrations).toEqual([...BACKUP_MIGRATIONS]);
    expect(dataName(archiveName("acme/accounts/Test_user@example.test/key.pem"))).toBe("acme/accounts/Test_user@example.test/key.pem");
  });
  test("unlisted staged files cannot be installed alongside validated files", async () => {
    const f = fixture(), created = await f.service.create(passphrase); await f.service.stage(created.bytes, passphrase);
    f.write(".restore-pending/files/npc.sqlite-wal", "injected");
    const before = f.read("keys/master.key"); expect(f.service.applyPending()).toBeNull(); expect(f.read("keys/master.key")).toBe(before);
    expect(f.logs.join()).toContain("previous data retained");
  });
  test("an interrupted apply is rolled back from the on-disk journal at next boot", async () => {
    const f = fixture(), created = await f.service.create(passphrase); f.close();
    f.write("keys/master.key", Buffer.alloc(32, 4).toString("base64")); const previousKey = f.read("keys/master.key");
    await f.service.stage(created.bytes, passphrase);
    const previous = "backups/pre-restore-interrupted";
    f.files.mkdir(join(f.config.dataDir, previous, "keys"));
    f.write(".restore-pending/apply.json", JSON.stringify({ previous, targets: [{ path: "keys/master.key", previous: true, replacement: true }] }));
    f.files.rename(join(f.config.dataDir, "keys/master.key"), join(f.config.dataDir, previous, "keys/master.key"));
    f.files.rename(join(f.config.dataDir, ".restore-pending/files/keys/master.key"), join(f.config.dataDir, "keys/master.key"));
    expect(f.read("keys/master.key")).not.toBe(previousKey);
    expect(f.service.applyPending()).toBeNull(); expect(f.read("keys/master.key")).toBe(previousKey);
    expect(f.logs.filter((line) => line.includes('"level":"error"'))).toHaveLength(1);
  });
  test("an unreadable apply journal stops boot and retains recovery files", async () => {
    const f = fixture(), created = await f.service.create(passphrase); await f.service.stage(created.bytes, passphrase);
    f.write(".restore-pending/apply.json", "{"); const before = f.read("keys/master.key");
    expect(() => f.service.applyPending()).toThrow("operator attention"); expect(f.read("keys/master.key")).toBe(before);
    expect(f.files.exists(join(f.config.dataDir, ".restore-pending/complete"))).toBe(true);
    expect(f.logs.filter((line) => line.includes('"level":"error"'))).toHaveLength(1);
  });
  test("allowlist intent survives a CrowdSec failure and is removed only after a successful retry", async () => {
    const f = fixture(), created = await f.service.create(passphrase); await f.service.stage(created.bytes, passphrase); f.close();
    expect(f.service.applyPending()).not.toBeNull();
    const calls: string[] = [];
    const cscli = { allowlistsList: () => Promise.reject(new Error("Unavailable")),
      allowlistsCreate: (name: string) => { calls.push(name); return Promise.resolve(); },
      allowlistsAdd: (_name: string, value: string) => { calls.push(value); return Promise.resolve(); } };
    await rejects(restorePendingAllowlists({ ...f.deps, cscli }), /Unavailable/);
    expect(f.files.exists(join(f.config.dataDir, ".restore-allowlists.json"))).toBe(true);
    await restorePendingAllowlists({ ...f.deps, cscli: { ...cscli, allowlistsList: () => Promise.resolve([]) } });
    expect(calls).toEqual(["office", "192.0.2.1"]);
    expect(f.files.exists(join(f.config.dataDir, ".restore-allowlists.json"))).toBe(false);
    await restorePendingAllowlists({ ...f.deps, cscli });
  });
  test("restored runtime forces bouncer registration and avoids destination generation IDs", async () => {
    const f = fixture(); f.db.execute("INSERT INTO settings (key, value, updated_at) VALUES ('security.bouncer_key_enc', '\"sealed-donor-key\"', ?)", [f.now().toISOString()]);
    const created = await f.service.create(passphrase); f.close(); await f.service.stage(created.bytes, passphrase); f.service.applyPending();
    f.write("nginx/gen-100/http/host.conf", "preserved old render");
    const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
    try {
      prepareRestoredRuntime({ ...f.deps, db });
      expect(db.query("SELECT value FROM settings WHERE key = 'security.bouncer_key_enc'")).toEqual([{ value: "null" }]);
      expect(db.query("SELECT seq FROM sqlite_sequence WHERE name = 'config_generations'")).toEqual([{ seq: 100 }]);
      expect(f.read("nginx/gen-100/http/host.conf")).toBe("preserved old render");
    } finally { db.close(); }
  });
});
