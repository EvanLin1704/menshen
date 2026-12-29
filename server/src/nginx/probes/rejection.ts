import { IdSchema } from "@npc/shared";
import { openDatabase } from "../../adapters/sqlite";
import { createFileSystem } from "../../adapters/fs";
import { managedRoots, readConfig } from "../../paths";
import { createConfigEngine } from "../engine";

async function main() {
  const paths = readConfig({});
  const files = createFileSystem(managedRoots(paths));
  const runtime = createFileSystem({ writable: [], readOnlyFiles: ["/run/nginx/nginx.pid"] });
  const pid = IdSchema.parse(Number(process.env.NPC_PROBE_PID ?? runtime.readText("/run/nginx/nginx.pid").trim()));
  process.kill(pid, 0);
  const db = openDatabase("/data/npc.sqlite", files);
  const engine = createConfigEngine({ db, files, paths, supervisor: {
    status: () => ({ running: true, pid, restarts: 0, lastExitCode: null, since: null }),
    reload() { throw new Error("Rejected candidate must never reach reload"); },
  } });
  const host = db.query<{ id: number; advanced_config: string }>("SELECT id, advanced_config FROM proxy_hosts WHERE domain_names = ?", ['["acceptance.test"]'])[0];
  if (!host) throw new Error("Acceptance host missing");
  const before = files.readlink("/data/nginx/current");
  try {
    db.execute("UPDATE proxy_hosts SET advanced_config = ? WHERE id = ?", ["npc_deliberately_invalid_directive on;", host.id]);
    const result = await engine.apply("acceptance-broken-advanced-config", { kind: "system", role: "admin", label: "acceptance" });
    console.log(JSON.stringify(result));
    if (result.status !== "failed" || result.error !== "nginx_rejected" || !result.nginxTestOutput?.includes("unknown directive")) throw new Error("Expected nginx_rejected with nginx -t output");
    if (files.readlink("/data/nginx/current") !== before) throw new Error("Rejection changed current");
    process.kill(pid, 0);
    console.log(`REJECTION PASS: ${before} retained; master ${pid} still running; zero reloads`);
  } finally {
    db.execute("UPDATE proxy_hosts SET advanced_config = ? WHERE id = ?", [host.advanced_config, host.id]);
    engine.close(); db.close();
  }
}
if (import.meta.main) void main().catch((error: unknown) => { console.error(error); process.exitCode = 1; });
