import { createFileSystem } from "../../adapters/fs";
import { openDatabase } from "../../adapters/sqlite";
import { createLogger } from "../../adapters/logger";
import { ensureBootstrapCertificate } from "../../bootstrap/cert";
import { managedRoots, readConfig } from "../../paths";
import { NginxSupervisor } from "../../supervisor/nginx";
import { createConfigEngine } from "../engine";

async function main() {
  process.umask(0o077);
  const paths = readConfig({});
  const files = createFileSystem(managedRoots(paths));
  files.mkdir("/run/npc");
  await ensureBootstrapCertificate("/data", paths.opensslBinary, files);
  const db = openDatabase("/data/probe.sqlite", files);
  db.migrate();
  const nginx = new NginxSupervisor({ paths });
  const engine = createConfigEngine({ db, files, paths, supervisor: nginx, logger: createLogger("engine-probe") });
  const blocker = new NginxSupervisor({ paths: { nginxBinary: paths.nginxBinary, nginxConfig: "/run/npc/blocker.conf" } });
  const actor = { kind: "system", role: "admin", label: "acceptance" } as const;
  try {
    await engine.ensureInitialGeneration();
    nginx.start();
    for (let i = 0; ; i++) {
      try { await fetch("http://127.0.0.1:80/.well-known/acme-challenge/x", { signal: AbortSignal.timeout(1000) }); break; }
      catch { if (i === 100) throw new Error("nginx not ready"); await new Promise((resolve) => setTimeout(resolve, 20)); }
    }
    db.execute("UPDATE settings SET value = ? WHERE key = 'nginx.default_site'", ['{"mode":"landing"}']);
    const applied = await engine.apply("real-reload", actor);
    console.log(JSON.stringify(applied));
    if (applied.status !== "applied") throw new Error("Real apply failed");
    if ((await fetch("http://127.0.0.1:80/")).status !== 200) throw new Error("Landing generation not served");
    const previous = engine.status().currentGeneration;
    files.writeText("/run/npc/blocker.conf", "pid /run/npc/blocker.pid;\nerror_log stderr warn;\nevents {}\nstream { server { listen 19090; proxy_pass 127.0.0.1:80; } }\n");
    blocker.start();
    for (let i = 0; ; i++) {
      try { if ((await fetch("http://127.0.0.1:19090/")).status === 200) break; }
      catch { if (i === 100) throw new Error("Blocker not ready"); }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const now = new Date().toISOString();
    db.execute("INSERT INTO streams(incoming_port, forwarding_host, forwarding_port, tcp_forwarding, udp_forwarding, owner_user_id, created_at, updated_at) VALUES (19090, '127.0.0.1', 80, 1, 0, 1, ?, ?)", [now, now]);
    const rollback = await engine.apply("real-bind-failure", actor);
    console.log(JSON.stringify(rollback));
    if (rollback.status !== "rolled_back" || rollback.error?.includes("rollback failed")) throw new Error("Real rollback failed");
    if (engine.status().currentGeneration !== previous || (await fetch("http://127.0.0.1:80/")).status !== 200) throw new Error("Previous generation not serving after rollback");
    console.log("ENGINE PASS: real test/swap/reload/new workers; forced bind failure rolled back; previous generation still serves 200");
  } finally { engine.close(); await blocker.stop(); await nginx.stop(); db.close(); }
}
if (import.meta.main) void main().catch((error: unknown) => { console.error(error); process.exitCode = 1; });
