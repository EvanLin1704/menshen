import { defaultFileSystem as files } from "../adapters/fs";
import { openDatabase } from "../adapters/sqlite";
import { NginxSupervisor } from "../supervisor/nginx";
import { createLogger } from "../adapters/logger";
import { ensureBootstrapCertificate } from "../bootstrap/cert";

async function probe(): Promise<void> {
  files.mkdir("/run/npc");
  await ensureBootstrapCertificate("/data", "/usr/local/bin/openssl");
  const key = files.readText("/data/certs/bootstrap/key.pem");
  await ensureBootstrapCertificate("/data", "/usr/local/bin/openssl");
  if (files.mode("/data/certs/bootstrap/key.pem") !== 0o600 || files.readText("/data/certs/bootstrap/key.pem") !== key) {
    throw new Error("Bootstrap identity permissions/reuse failure");
  }
  console.log("BOOTSTRAP PASS: compiled daemon adapters generate and reuse a private identity with the shipped static OpenSSL on /data tmpfs");
  const db = openDatabase("/data/probe.sqlite");
  try {
    db.migrate(); db.migrate();
    db.execute("INSERT INTO settings VALUES (?, ?, ?)", ["probe", "persisted", new Date().toISOString()]);
    if (db.query("PRAGMA journal_mode")[0]?.journal_mode !== "wal") throw new Error("WAL not enabled");
    db.backupTo("/data/snapshot.sqlite");
    const backup = openDatabase("/data/snapshot.sqlite");
    try {
      if (!db.integrityCheck() || !backup.integrityCheck() ||
        backup.query("SELECT value FROM settings WHERE key = 'probe'")[0]?.value !== "persisted") {
        throw new Error("SQLite snapshot/integrity failure");
      }
    } finally { backup.close(); }
  } finally { db.close(); }
  console.log("S3 PASS: compiled Bun SQLite WAL, idempotent migrations, VACUUM INTO and integrity_check on /data with read-only rootfs");

  const config = "/run/npc/probe.conf";
  const valid = "pid /run/npc/nginx.pid;\nerror_log stderr notice;\nevents {}\n";
  files.writeText(config, valid);
  const nginx = new NginxSupervisor({ paths: { nginxBinary: "/usr/local/sbin/nginx", nginxConfig: config }, logger: createLogger("reload-probe") });
  nginx.start();
  try {
    for (let i = 0; i < 100; i++) {
      try { files.readText("/run/npc/nginx.pid"); break; } catch {
        if (i === 99) throw new Error("nginx did not become ready");
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
    const pid = nginx.status().pid;
    files.writeText(config, "invalid_config;\n");
    if (await nginx.reload()) throw new Error("Invalid configuration was accepted");
    if (!nginx.status().running || nginx.status().pid !== pid) throw new Error("Rejected reload changed the master");
    files.writeText(config, valid);
    if (!await nginx.reload()) throw new Error("Valid configuration was rejected");
    console.log("RELOAD PASS: invalid configuration rejected and logged; live master retained; restored configuration reload accepted");
  } finally { await nginx.stop(); }
}

if (import.meta.main) void probe().catch((error: unknown) => { console.error(error); process.exitCode = 1; });
