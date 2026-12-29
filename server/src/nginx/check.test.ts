import { expect, test } from "bun:test";
import { rejects } from "node:assert/strict";
import { join } from "node:path";
import { createLogger } from "../adapters/logger";
import { prepareRestoredRuntime } from "../backup/service";
import { result } from "../certs/testing/fixture";
import { proposalFixture, site } from "../proposals/testing";
import type { ProposalFixture } from "../proposals/testing";
import { createConfigEngine } from "./engine";
import { CHECK_GENERATION } from "./reconciler";

const using = async (work: (f: ProposalFixture) => Promise<void>) => { const f = await proposalFixture(); try { await work(f); } finally { f.cleanup(); } };
const root = (f: ProposalFixture, name = "") => join(f.config.dataDir, "nginx", name);
const host = { ...site, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false, accessListId: null, certificateId: null, advancedConfig: "", enabled: true, locations: [] };
const rename = (f: ProposalFixture) => () => { f.db.execute("UPDATE proxy_hosts SET forward_port = 4000"); return "done"; };

test("a check tests the changed configuration in the reserved directory, rolls back, and a real apply still works", () => using(async (f) => {
  await f.create("/proxy-hosts", host);
  const database = f.dump(), files = f.tree(), seen: string[] = [];
  f.intercept((argv) => {
    if (argv[0] !== f.config.nginxBinary) return undefined;
    const link = f.files.readlink(root(f, "testing"));
    seen.push(link);
    if (link === `gen-${CHECK_GENERATION}`) seen.push(String(Object.entries(f.tree(root(f, link))).some(([, text]) => text.includes("10.0.0.5:4000"))), String(f.db.query("SELECT forward_port FROM proxy_hosts")[0]!["forward_port"]));
    return Promise.resolve({ ...result, stderr: "test is successful" });
  });
  expect(await f.areas.engine.check(rename(f))).toEqual({ value: "done", accepted: true, output: "test is successful" });
  expect(seen).toEqual([`gen-${CHECK_GENERATION}`, "true", "3000"]);
  expect(f.dump()).toEqual(database); expect(f.tree()).toEqual(files);
  expect(f.areas.engine.status().drift).toMatchObject({ detected: false });
  const current = f.files.readlink(root(f, "current"));
  const [check, applied] = await Promise.all([f.areas.engine.check(rename(f)), (f.db.execute("UPDATE proxy_hosts SET forward_port = 5000"), f.areas.engine.apply("test", { kind: "system", role: "admin", label: "test" }))]);
  expect([check.accepted, applied.status]).toEqual([true, "applied"]);
  expect(f.files.readlink(root(f, "current"))).not.toBe(current);
  expect(f.files.readlink(root(f, "testing"))).toBe(f.files.readlink(root(f, "current")));
  expect(f.files.exists(root(f, `gen-${CHECK_GENERATION}`))).toBe(false);
}));

test("a check that nginx or the renderer refuses, or that throws, leaves nothing behind", () => using(async (f) => {
  await f.create("/proxy-hosts", host);
  const list = await f.create("/access-lists", { name: "Office", satisfyAny: true, passAuth: false, auth: [], clients: [{ address: "192.0.2.1", directive: "allow" }] });
  const database = f.dump(), files = f.tree();
  f.intercept((argv) => argv[0] === f.config.nginxBinary ? Promise.resolve({ ...result, exitCode: 1, stderr: "[emerg] no" }) : undefined);
  expect(await f.areas.engine.check(rename(f))).toEqual({ value: "done", accepted: false, output: "[emerg] no" });
  f.intercept((argv) => argv[0] === f.config.nginxBinary ? Promise.reject(new Error("spawn failed")) : undefined);
  await rejects(f.areas.engine.check(rename(f)), /spawn failed/);
  await rejects(f.areas.engine.check(() => { rename(f)(); throw new Error("work failed"); }), /work failed/);
  f.intercept(undefined);
  const unrenderable = await f.areas.engine.check(() => { f.db.execute("UPDATE proxy_hosts SET forward_auth_url = 'https://auth.test', access_list_id = ?", [list]); });
  expect(unrenderable.accepted).toBe(false); expect(unrenderable.output).toContain("Forward-auth cannot be combined");
  expect(f.dump()).toEqual(database); expect(f.tree()).toEqual(files);
  expect((await f.areas.engine.check(rename(f))).accepted).toBe(true);
}));

test("a directory left by a crash is removed at the next start and testing points at the active generation; a restore ignores its number", () => using((f) => {
  const files = f.tree(), leftover = root(f, `gen-${CHECK_GENERATION}`);
  f.files.mkdir(join(leftover, "http")); f.files.writeText(join(leftover, "nginx.conf"), "broken");
  f.files.replaceSymlink(`gen-${CHECK_GENERATION}`, root(f, "testing"));
  const engine = createConfigEngine({ db: f.db, paths: f.config, files: f.files, logger: createLogger("test", () => {}), processes: { run: () => Promise.resolve(result) },
    supervisor: { status: () => ({ running: true, pid: 1, restarts: 0, lastExitCode: null, since: null }), reload: () => Promise.resolve(true) },
    observation: { prepare() {}, errorLog: () => Buffer.alloc(0), workers: () => [1] } });
  try { expect(f.tree()).toEqual(files); } finally { engine.close(); }
  f.files.mkdir(root(f, "gen-7")); f.files.mkdir(leftover); f.files.writeText(join(f.config.dataDir, ".restore-allowlists.json"), "[]");
  prepareRestoredRuntime({ db: f.db, files: f.files, dataDir: f.config.dataDir });
  expect(f.db.query("SELECT seq FROM sqlite_sequence WHERE name = 'config_generations'")).toEqual([{ seq: 7 }]);
  return Promise.resolve();
}));

test("a certificate that is still being requested is left out of the check and used by the real apply", () => using(async (f) => {
  await f.acme();
  const seen: string[] = [];
  f.intercept((argv) => {
    if (argv[0] === f.config.nginxBinary) seen.push(f.files.readText(root(f, `${f.files.readlink(root(f, "testing"))}/http/proxy-1.conf`)));
    return undefined;
  });
  const id = await f.propose([{ type: "request_certificate", domainNames: ["example.test", "www.example.test"], challenge: "http-01" },
    { type: "create_proxy_host", host: { ...site, domainNames: ["example.test"], certificateId: { operation: 1 } } }]);
  expect(seen.length).toBe(1);
  expect(seen[0]).toContain("ssl_certificate /data/certs/bootstrap/cert.pem;"); expect(seen[0]).toContain('"https://" .. ngx.var.host'); expect(seen[0]).not.toContain('ssl_certificate "');
  f.issue();
  expect((await f.carryOut(id)).status).toBe("applied");
  expect(f.files.readText(root(f, `${f.files.readlink(root(f, "current"))}/http/proxy-1.conf`))).toContain('ssl_certificate "/data/certs/1/fullchain.pem";');
}));
