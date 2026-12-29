import { expect, test } from "bun:test";
import { rejects } from "node:assert/strict";
import { join } from "node:path";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import { createTestLayout, unsafeSymlinkForTest } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { createConfigEngine } from "./engine";
import type { Principal } from "./engine";
import { createHostModelRepository } from "./model";
import { migrateCore } from "../main";
import { migrateNginx } from "./migration";
import { emptyModel } from "./fixtures";
import { registerNginx } from "./routes";
import { hashPassword, htpasswd } from "./htpasswd";
import { createFileSystem } from "../adapters/fs";
import { createReconciler } from "./reconciler";
import { STREAM_BANS_HEADER } from "./render/stream-bans";

const actor: Principal = { kind: "user", role: "admin", userId: 1, label: "test" };
function fixture() {
  const layout = createTestLayout();
  const db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files);
  migrateCore(db); migrateNginx(db);
  const model = emptyModel();
  let log = Buffer.from("old [emerg] must not cause rollback\n");
  let worker = 10;
  let exitCode = 0;
  let reloads = 0;
  let rejectReload = false;
  let failVerification = false;
  let changeWorkers = true;
  let running = true;
  let checks = 0;
  let checking = 0, maxChecking = 0;
  const audits: unknown[] = [];
  const commands: readonly string[][] = [];
  const mutableCommands: string[][] = commands as string[][];
  const logs: string[] = [];
  const logger = createLogger("test", (line) => logs.push(line));
  const engine = createConfigEngine({ db, paths: layout.config, files: layout.files, logger,
    audit: { record: (entry) => { audits.push(entry); } },
    repository: { ...createHostModelRepository(db), load: () => structuredClone(model) }, verificationMs: 10,
    processes: { async run(argv) {
      checks++; checking++; maxChecking = Math.max(maxChecking, checking);
      mutableCommands.push([...argv]); await new Promise((resolve) => setTimeout(resolve, 2)); checking--;
      return { exitCode, durationMs: 1, stdout: "", stderr: exitCode ? "[emerg] unknown directive invalid" : "configuration test is successful", stdoutTruncated: false, stderrTruncated: false };
    } },
    supervisor: {
      status: () => ({ running, pid: 1, restarts: 0, lastExitCode: null, since: null }),
      reload: () => {
        reloads++;
        if (rejectReload) { rejectReload = false; return Promise.resolve(false); }
        if (changeWorkers) worker++;
        if (failVerification) { log = Buffer.concat([log, Buffer.from("new [alert] worker startup failed\n")]); failVerification = false; }
        return Promise.resolve(true);
      },
    }, observation: { prepare() {}, errorLog: () => log, workers: () => [worker] },
  });
  return { ...layout, db, engine, model, logs, commands, audits, maxChecking: () => maxChecking,
    checks: () => checks, reloads: () => reloads, reject: () => { exitCode = 1; }, accept: () => { exitCode = 0; },
    rejectReload: () => { rejectReload = true; }, failVerification: () => { failVerification = true; },
    stopWorkerChange: () => { changeWorkers = false; }, stopMaster: () => { running = false; },
    cleanup() { engine.close(); db.close(); layout.cleanup(); },
  };
}

test("initial generation is private and tested before startup; apply swaps and supersedes; unchanged skips reload", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    expect(f.reloads()).toBe(0);
    const root = join(f.config.dataDir, "nginx");
    expect(f.files.readlink(join(root, "current"))).toBe("gen-1");
    expect(f.files.mode(join(root, "gen-1"))).toBe(0o700);
    expect(f.files.mode(join(root, "gen-1/http/00-default.conf"))).toBe(0o600);
    f.model.defaultSite = { mode: "landing" };
    const applied = await f.engine.apply("test", actor);
    expect(applied.status).toBe("applied");
    expect(f.files.readlink(join(root, "current"))).toBe("gen-2");
    expect(f.engine.listGenerations().map((row) => row.status)).toEqual(["applied", "superseded"]);
    expect(await f.engine.apply("again", actor)).toEqual({ generationId: 2, status: "unchanged" });
    expect(f.reloads()).toBe(1);
    expect(f.commands.every((argv) => argv.join(" ") === `${f.config.nginxBinary} -t -e stderr -c ${f.config.nginxTestConfig}`)).toBe(true);
    expect(f.engine.status().drift.detected).toBe(false);
    expect(f.db.query("SELECT * FROM config_generation_files")).toHaveLength(2);
  } finally { f.cleanup(); }
});

test("stream bans file exists before startup, shares the apply queue, skips unchanged and adds no generation/audit rows", async () => {
  const f = fixture(), path = join(f.config.dataDir, "nginx/stream-bans.conf");
  try {
    expect(f.files.readText(path)).toBe(STREAM_BANS_HEADER);
    await f.engine.ensureInitialGeneration();
    const rows = f.db.query("SELECT * FROM config_generations"), auditCount = f.audits.length, lastApply = f.engine.status().lastApply;
    const a = STREAM_BANS_HEADER + "deny 192.0.2.1;\n", b = STREAM_BANS_HEADER + "deny ::1;\n";
    expect(await f.engine.applyStreamBans(a)).toBe(true);
    const checks = f.checks(), reloads = f.reloads();
    expect(await f.engine.applyStreamBans(a)).toBe(false);
    expect(f.checks()).toBe(checks); expect(f.reloads()).toBe(reloads);
    expect(f.db.query("SELECT * FROM config_generations")).toEqual(rows);
    expect(f.audits).toHaveLength(auditCount);
    expect(f.engine.status().lastApply).toEqual(lastApply);
    expect(f.logs.filter((line) => line.includes("nginx stream bans applied"))).toHaveLength(1);
    expect(f.logs.at(-1)).toContain('"entries":1');
    f.model.defaultSite = { mode: "landing" };
    const results = await Promise.all([f.engine.apply("concurrent with bans", actor), f.engine.applyStreamBans(b), f.engine.apply("unchanged", actor), f.engine.applyStreamBans(a)]);
    expect(results[0]).toMatchObject({ status: "applied" }); expect(results[2]).toMatchObject({ status: "unchanged" });
    expect(f.maxChecking()).toBe(1);
    expect(f.files.readText(path)).toBe(a);
    expect(f.engine.listGenerations()).toHaveLength(2);
    expect(f.audits).toHaveLength(auditCount + 1);
    expect(f.engine.status().drift.detected).toBe(false);
    expect(f.files.list(join(f.config.dataDir, "nginx")).some((name) => name.startsWith(".stream-bans-"))).toBe(false);
    const beforeInvalid = f.checks();
    await rejects(f.engine.applyStreamBans(STREAM_BANS_HEADER + "allow all;\n"));
    expect(f.checks()).toBe(beforeInvalid);
  } finally { f.cleanup(); }
});

for (const failure of ["test", "reload", "observation"] as const) {
  test(`stream bans ${failure} failure restores previous file, reloads it and leaves generation/audit rows alone`, async () => {
    const f = fixture(), path = join(f.config.dataDir, "nginx/stream-bans.conf");
    try {
      await f.engine.ensureInitialGeneration();
      const previous = STREAM_BANS_HEADER + "deny ::1;\n";
      await f.engine.applyStreamBans(previous);
      const rows = f.db.query("SELECT * FROM config_generations"), audits = [...f.audits], reloads = f.reloads();
      if (failure === "test") f.reject();
      if (failure === "reload") f.rejectReload();
      if (failure === "observation") f.failVerification();
      await rejects(f.engine.applyStreamBans(STREAM_BANS_HEADER + "deny 192.0.2.1;\n"));
      expect(f.files.readText(path)).toBe(previous);
      expect(f.reloads() - reloads).toBe(failure === "test" ? 1 : 2);
      expect(f.db.query("SELECT * FROM config_generations")).toEqual(rows);
      expect(f.audits).toEqual(audits);
      expect(f.engine.status().drift.detected).toBe(false);
      f.accept(); expect(await f.engine.applyStreamBans(STREAM_BANS_HEADER)).toBe(true);
    } finally { f.cleanup(); }
  });
}

test("nginx -t rejection retains current and deletes candidate; next apply can recover", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    f.model.defaultSite = { mode: "not_found" }; f.reject();
    const result = await f.engine.apply("broken", actor);
    expect(result).toMatchObject({ status: "failed", error: "nginx_rejected", generationId: 2 });
    expect(result.nginxTestOutput).toContain("unknown directive");
    expect(f.reloads()).toBe(0);
    expect(f.engine.status().currentGeneration).toBe(1);
    expect(f.files.exists(join(f.config.dataDir, "nginx/gen-2"))).toBe(false);
    f.accept();
    expect((await f.engine.apply("recovery", actor)).status).toBe("applied");
  } finally { f.cleanup(); }
});

for (const mode of ["log", "reload", "workers"] as const) {
  test(`verification failure (${mode}) rolls back and reloads the previous generation`, async () => {
    const f = fixture();
    try {
      await f.engine.ensureInitialGeneration();
      f.model.defaultSite = { mode: "landing" };
      if (mode === "log") f.failVerification();
      if (mode === "reload") f.rejectReload();
      if (mode === "workers") f.stopWorkerChange();
      const result = await f.engine.apply("rollback", actor);
      expect(result.status).toBe("rolled_back");
      expect(f.engine.status().currentGeneration).toBe(1);
      expect(f.files.readlink(join(f.config.dataDir, "nginx/current"))).toBe("gen-1");
      expect(f.reloads()).toBe(2);
      expect(f.engine.listGenerations()[0]?.status).toBe("rolled_back");
      expect(f.logs.some((line) => line.includes("nginx generation rolled back"))).toBe(true);
      if (mode === "workers") expect(result.error).toContain("rollback failed");
    } finally { f.cleanup(); }
  });
}

test("queue serializes concurrent applies and proceeds after failure", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    f.model.defaultSite = { mode: "landing" };
    const results = await Promise.all(Array.from({ length: 8 }, () => f.engine.apply("concurrent", actor)));
    expect(results.filter((result) => result.status === "applied")).toHaveLength(1);
    expect(results.filter((result) => result.status === "unchanged")).toHaveLength(7);
    expect(f.checks()).toBe(2);
    f.stopMaster(); f.model.defaultSite = { mode: "not_found" };
    expect((await f.engine.apply("stopped", actor)).status).toBe("failed");
    expect(f.engine.status().currentGeneration).toBe(2);
  } finally { f.cleanup(); }
});

test("reconciler detects changed, missing, extra and unsafe files plus moved symlink; reapply repairs drift", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    const root = join(f.config.dataDir, "nginx");
    const path = join(root, "gen-1/http/00-default.conf");
    f.files.writeText(path, "tampered");
    expect(f.engine.status().drift.files).toContain("http/00-default.conf");
    expect((await f.engine.apply("repair", actor)).status).toBe("applied");
    expect(f.engine.status().drift.detected).toBe(false);
    const next = join(root, "gen-2/http/00-default.conf");
    f.files.remove(next);
    f.files.writeText(join(root, "gen-2/http/extra.conf"), "extra");
    f.files.replaceSymlink("gen-1", join(root, "current"));
    expect(f.engine.status().drift.files).toEqual(["current", "http/00-default.conf", "http/extra.conf"]);
    unsafeSymlinkForTest("/etc/passwd", next);
    expect(f.engine.status().drift.files).toContain("http/00-default.conf");
    expect(f.logs.some((line) => line.includes("drift detected"))).toBe(true);
  } finally { f.cleanup(); }
});

test("watch and fallback detect drift without a status request", async () => {
  const f = fixture();
  let reconciler: ReturnType<typeof createReconciler> | undefined;
  try {
    await f.engine.ensureInitialGeneration();
    reconciler = createReconciler({ db: f.db, files: f.files, root: join(f.config.dataDir, "nginx"), current: () => 1,
      logger: createLogger("watch", (line) => f.logs.push(line)), intervalMs: 20 });
    reconciler.start();
    f.files.writeText(join(f.config.dataDir, "nginx/gen-1/http/00-default.conf"), "changed");
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(f.logs.some((line) => line.includes("drift detected"))).toBe(true);
  } finally { reconciler?.close(); f.cleanup(); }
});

test("retention keeps ten generations and leaves metadata for pruned files", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    for (let i = 0; i < 11; i++) {
      f.model.defaultSite = { mode: "redirect", redirectUrl: `https://example.test/${i}` };
      await f.engine.apply("retention", actor);
    }
    expect(f.files.list(join(f.config.dataDir, "nginx")).filter((name) => name.startsWith("gen-"))).toHaveLength(10);
    expect(f.engine.listGenerations()).toHaveLength(12);
    expect(f.engine.generationFiles(1)).toBeUndefined();
    expect(f.engine.generationFiles(12)?.size).toBe(1);
    for (let i = 0; i < 12; i++) {
      f.model.defaultSite = { mode: "redirect", redirectUrl: `https://rollback.test/${i}` };
      f.failVerification();
      expect((await f.engine.apply("retention-after-rollback", actor)).status).toBe("rolled_back");
    }
    expect(f.engine.status().currentGeneration).toBe(12);
    expect(f.files.list(join(f.config.dataDir, "nginx")).filter((name) => name.startsWith("gen-"))).toHaveLength(10);
    expect(f.engine.generationFiles(12)?.size).toBe(1);
  } finally { f.cleanup(); }
});

test("registerNginx enforces guard, admin files/apply, token scope, pagination and API envelopes", async () => {
  const f = fixture();
  try {
    await f.engine.ensureInitialGeneration();
    const app = new Hono();
    const roles = ["admin", "operator", "viewer"] as const;
    const guard: MiddlewareHandler = async (c, next) => { c.set("principal", { ...actor, role: roles.find((role) => role === c.req.header("Role")) ?? "admin" }); await next(); };
    registerNginx(app, { engine: f.engine }, guard);
    expect((await app.request("/nginx/status")).status).toBe(200);
    expect((await app.request("/nginx/generations?page=1&perPage=1")).status).toBe(200);
    expect((await app.request("/nginx/generations?page=-1")).status).toBe(400);
    expect((await app.request("/nginx/generations/1/files", { headers: { Role: "viewer" } })).status).toBe(403);
    expect((await app.request("/nginx/generations/1/files")).status).toBe(200);
    expect((await app.request("/nginx/generations/999/files")).status).toBe(404);
    expect((await app.request("/nginx/generations/0/files")).status).toBe(400);
    const response = await app.request("/nginx/apply", { method: "POST" });
    expect(await response.json()).toEqual({ item: null, apply: { generationId: 1, status: "unchanged" } });
    const anonymous = new Hono();
    registerNginx(anonymous, { engine: f.engine }, async (_c, next) => { await next(); });
    expect((await anonymous.request("/nginx/status")).status).toBe(401);
    const token = new Hono();
    registerNginx(token, { engine: f.engine }, async (c, next) => { c.set("principal", { ...actor, kind: "api_token", tokenScopes: ["read"] }); await next(); });
    expect((await token.request("/nginx/apply", { method: "POST" })).status).toBe(403);
  } finally { f.cleanup(); }
});

test("access-list password hashes brought over from another installation still render unchanged", () => {
  const hashes = [...["2a", "2b", "2y"].map((version) => `$${version}$10$${"a".repeat(53)}`), `$apr1$salt1234$${"b".repeat(22)}`, `{SHA}${"C".repeat(27)}=`, `{SSHA}${"D".repeat(32)}`];
  expect(htpasswd(hashes.map((passwordHash, i) => ({ username: `user${i}`, passwordHash })))).toBe(hashes.map((hash, i) => `user${i}:${hash}\n`).join(""));
});

test("bcrypt entries validate usernames/hashes and refuse crypt-incompatible passwords", async () => {
  const hash = await hashPassword("a-long-password-12");
  expect(hash).toStartWith("$2b$10$");
  expect(await Bun.password.verify("a-long-password-12", hash)).toBe(true);
  expect(htpasswd([{ username: "test", passwordHash: hash }])).toBe(`test:${hash}\n`);
  expect(() => htpasswd([{ username: "evil\nroot", passwordHash: hash }])).toThrow();
  expect(() => htpasswd([{ username: "test", passwordHash: "x\n" }])).toThrow();
  expect(await hashPassword("x".repeat(73)).then(() => "", (error: unknown) => String(error))).toContain("72");
  expect(await hashPassword("long\0password-1234").then(() => "", (error: unknown) => String(error))).toContain("NUL");
});

test("image test configuration differs only in the two include paths", () => {
  const config = join(import.meta.dir, "../../../image/rootfs/etc/nginx/nginx.conf");
  const testConfig = join(import.meta.dir, "../../../image/rootfs/etc/nginx/nginx-test.conf");
  const fs = createFileSystem({ writable: [], readOnlyFiles: [config, testConfig] });
  expect(fs.readText(config).replaceAll("/data/nginx/current/", "/data/nginx/testing/")).toBe(fs.readText(testConfig));
  expect(fs.readText(config).match(/\/data\/nginx\/current\//g)).toHaveLength(2);
});

test("engine supplies confined GeoIP availability and cached Cloudflare CIDRs to preview and apply", async () => {
  const f = fixture();
  try {
    const proxy = (await import("./fixtures")).proxyModel().proxyHosts[0]!;
    Object.assign(proxy, { geoMode: "deny", geoCountries: ["TW"] }); f.model.proxyHosts = [proxy];
    f.model.settings.security.geoip.enabled = true;
    const missing = await f.engine.renderPreview();
    expect([...missing.values()].join("")).not.toContain("$npc_geo_country");
    await f.engine.ensureInitialGeneration();
    expect(f.logs.some((line) => line.includes("country rules skipped"))).toBe(true);
    f.files.mkdir(join(f.config.dataDir, "geoip"));
    f.files.writeText(join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"), "fixture availability only; nginx testing is injected");
    expect((await f.engine.renderPreview()).get("http/01-security.conf")).toContain("geoip2 /data/geoip/dbip-country-lite.mmdb");
    expect((await f.engine.apply("GeoIP activated", actor)).status).toBe("applied");
    f.files.mkdir(join(f.config.dataDir, "trusted-proxies"));
    f.files.writeText(join(f.config.dataDir, "trusted-proxies/cloudflare.json"), '["192.0.2.0/24"]');
    f.model.settings.security.trustedProxies.cloudflare = true;
    expect((await f.engine.renderPreview()).get("http/01-security.conf")).toContain("set_real_ip_from 192.0.2.0/24;");
    expect((await f.engine.apply("trusted proxies activated", actor)).status).toBe("applied");
    f.files.writeText(join(f.config.dataDir, "trusted-proxies/cloudflare.json"), '["0.0.0.0/0; return 200"]');
    expect(() => f.engine.renderPreview()).toThrow();
  } finally { f.cleanup(); }
});

test("engine warns for stream-only country rules without a GeoIP database and renders them once available", async () => {
  const f = fixture();
  try {
    const model = (await import("./render/stream.fixtures")).streamCountryModels().get("allow-hostname")!;
    f.model.streams = model.streams; f.model.settings.security.geoip.enabled = true;
    await f.engine.ensureInitialGeneration();
    expect(f.logs.filter((line) => line.includes("GeoIP database unavailable; country rules skipped"))).toHaveLength(1);
    expect((await f.engine.renderPreview()).has("stream/00-geoip.conf")).toBe(false);
    f.files.mkdir(join(f.config.dataDir, "geoip"));
    f.files.writeText(join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"), "availability fixture; nginx process is injected");
    expect((await f.engine.apply("stream country database available", actor)).status).toBe("applied");
    expect((await f.engine.renderPreview()).get("stream/00-geoip.conf")).toContain("$npc_stream_country country iso_code;");
    expect(f.logs.filter((line) => line.includes("GeoIP database unavailable; country rules skipped"))).toHaveLength(1);
  } finally { f.cleanup(); }
});
