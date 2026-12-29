import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { IpsRulesUpdateSchema, IpsStatusSchema } from "@npc/shared";
import type { ProcessAdapter, ProcessResult } from "../adapters/spawn";
import type { Fetch } from "./common";
import { updatesFixture } from "../updates/testing";
import { createIpsSwitch } from "./ips-switch";
import { createIps, IPS_BINARY, IPS_CONFIG, IPS_RULES_URL } from "./ips";
import { IPS_ARCHIVE_LIMIT, IPS_ARCHIVE_NAME } from "./ips-archive";
import { rulesArchive, tarArchive, tarEntry } from "./ips-archive.testing";
import { gzipSync } from "node:zlib";
import { IpsSocketAbsentError } from "./ips-socket";
import { createUpdatesScheduler } from "../updates/scheduler";
import { createUpdateOperations } from "../updates/operations";
import { securityFixture } from "./testing";

const rules = 'alert tcp any any -> any any (msg:"safe"; sid:1000001; rev:1;)\n';
const processResult: ProcessResult = { exitCode: 0, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false, durationMs: 1 };
function fixture() {
  const f = updatesFixture(), root = join(f.config.dataDir, "suricata"), active = join(root, "rules/active.rules");
  f.files.mkdir(join(root, "rules"));
  let body = rules, validation = processResult, absent = false, unavailable = false, installed = true, reloads = 0, failures = 0;
  let fetcher: Fetch | undefined, guard: (() => Promise<void>) | undefined, archiveOverride: Buffer | undefined;
  const archive = () => archiveOverride ?? rulesArchive(body);
  const commands: string[][] = [];
  const downloads: string[] = [];
  const abort = new AbortController();
  const spawn: ProcessAdapter = { run: () => Promise.reject(new Error("Use cancellable start")), start(argv, options) {
    commands.push([...argv]);
    expect(argv[0]).toBe(IPS_BINARY); expect(argv.slice(1, 5)).toEqual(["-T", "-c", IPS_CONFIG, "-S"]);
    expect(options.maxOutputBytes).toBe(65536); expect(options.timeoutMs).toBe(90000); expect(options.env).toEqual({});
    expect(f.files.readText(argv[5]!)).toBe(body);
    return { pid: 1, kill() {}, exited: Promise.resolve(validation) };
  } };
  const power = createIpsSwitch({ ...f, dataDir: f.config.dataDir, contact: () => Promise.resolve(!absent) });
  const service = createIps({ ...f, dataDir: f.config.dataDir, power, spawn, signal: abort.signal,
    files: { ...f.files, exists(path, kind) { return path === IPS_BINARY || path === IPS_CONFIG ? installed : f.files.exists(path, kind); } },
    fetch: async (url, init) => {
      expect(url.startsWith("https://")).toBe(true); expect(init?.redirect).toBe("error"); downloads.push(url);
      if (fetcher) return fetcher(url, init);
      return new Response(url.endsWith(".md5") ? createHash("md5").update(archive()).digest("hex") : new Uint8Array(archive()));
    },
    cscli: { alertsCount(query) { expect(query).toEqual({ sinceSeconds: 86400, scenarioPrefix: "crowdsecurity/suricata-" }); return Promise.resolve(7); } },
    socket: { status: () => {
      if (absent) return Promise.reject(new IpsSocketAbsentError());
      if (unavailable) return Promise.reject(new Error("Malformed socket"));
      return Promise.resolve({ version: "8.0.8 RELEASE", uptimeSeconds: 9,
        rules: { loaded: 1, failed: 0, updatedAt: f.now().toISOString() }, capture: { packets: 100, drops: 2 } });
    }, reload: () => {
      reloads++;
      if (absent) return Promise.reject(new IpsSocketAbsentError());
      if (reloads <= failures || unavailable) return Promise.reject(new Error("secret rule text must not escape"));
      expect(f.files.exists(active) ? f.files.readText(active) : "").not.toContain("bad");
      return Promise.resolve({ count: 1, updatedAt: f.now().toISOString() });
    } } });
  return { ...f, service, active, commands, downloads, abort,
    body(value: string) { body = value; archiveOverride = undefined; }, archive, setArchive(value: Buffer) { archiveOverride = value; },
    validation(value: Partial<ProcessResult>) { validation = { ...processResult, ...value }; },
    absent() { absent = true; }, unavailable() { unavailable = true; }, installed(value: boolean) { installed = value; },
    failReloads(count: number) { failures = count; }, reloads: () => reloads,
    fetch(value: Fetch) { fetcher = value; }, guard(value: () => Promise<void>) { guard = value; },
    update() { return service.update({ ...(guard ? { beforeActivate: guard } : {}) }); } };
}

test("IPS rules validate, atomically activate, retain previous bytes and suppress an unchanged digest", async () => {
  const f = fixture(); f.files.writeText(f.active, "old rules\n");
  try {
    expect(await f.update()).toMatchObject({ outcome: "applied", running: true, count: 1 });
    expect(f.downloads).toEqual([IPS_RULES_URL, `${IPS_RULES_URL}.md5`]);
    expect(f.files.readText(f.active)).toBe(rules); expect(f.files.readText(`${f.active}.previous`)).toBe("old rules\n");
    expect(f.files.mode(f.active)).toBe(0o640);
    expect(f.commands).toHaveLength(1); expect(f.reloads()).toBe(1);
    expect(JSON.parse(f.db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.ips_rules'")[0]!.value) as unknown)
      .toMatchObject({ archiveDigest: createHash("md5").update(f.archive()).digest("hex") });
    expect(await f.update()).toMatchObject({ outcome: "unchanged", running: true });
    expect(f.commands).toHaveLength(1); expect(f.reloads()).toBe(1);
    expect(f.files.list(join(f.config.dataDir, "suricata/rules")).sort()).toEqual(["active.rules", "active.rules.previous"]);
  } finally { f.cleanup(); }
});

test("IPS profile off prepares rules and metadata; socket status uses nullable unavailable counters", async () => {
  const f = fixture(); f.absent();
  try {
    const result = IpsRulesUpdateSchema.parse(await f.update()); expect(result).toMatchObject({ outcome: "applied", running: false, count: 1 });
    expect(f.files.readText(f.active)).toBe(rules);
    expect(IpsStatusSchema.parse(await f.service.status())).toEqual({ installed: true, enabled: false, container: false, running: false, version: null, uptimeSeconds: null,
      rules: { loaded: null, failed: null, updatedAt: result.updatedAt }, capture: { packets: null, drops: null }, alertsLast24h: 7 });
    f.installed(false); expect((await f.service.status()).installed).toBe(false);
  } finally { f.cleanup(); }
});

test("IPS status validates a live engine and treats invalid replies as unavailable", async () => {
  const f = fixture();
  try {
    expect(await f.service.status()).toMatchObject({ installed: true, running: true, version: "8.0.8 RELEASE", uptimeSeconds: 9,
      rules: { loaded: 1, failed: 0 }, capture: { packets: 100, drops: 2 }, alertsLast24h: 7 });
    f.unavailable(); expect(await f.service.status()).toMatchObject({ running: false, rules: { loaded: null, failed: null } });
  } finally { f.cleanup(); }
});

for (const kind of ["md5", "digest-format", "header-cap", "stream-cap", "digest-cap", "missing", "validation", "output-cap"]) test(`IPS rules reject ${kind} before activation`, async () => {
  const f = fixture(); f.files.writeText(f.active, "old rules\n");
  try {
    if (kind === "validation") f.validation({ exitCode: 1 });
    else if (kind === "output-cap") f.validation({ stdoutTruncated: true });
    else f.fetch((url) => {
      if (kind === "header-cap") return Promise.resolve(new Response("x", { headers: { "Content-Length": String(IPS_ARCHIVE_LIMIT + 1) } }));
      if (kind === "stream-cap") return Promise.resolve(new Response(new Uint8Array(IPS_ARCHIVE_LIMIT + 1)));
      if (kind === "missing") return Promise.resolve(new Response(null, { status: 404 }));
      return Promise.resolve(new Response(url.endsWith(".md5") ? kind === "md5" ? "0".repeat(32) :
        kind === "digest-cap" ? "a".repeat(1025) : "invalid" : new Uint8Array(f.archive())));
    });
    expect(await f.update()).toMatchObject({ outcome: "failed" });
    expect(f.files.readText(f.active)).toBe("old rules\n"); expect(f.reloads()).toBe(0);
    expect(f.files.list(join(f.config.dataDir, "suricata/rules"))).toEqual(["active.rules"]);
  } finally { f.cleanup(); }
});

test("IPS accepts an archive checksum filename and rejects malformed tar with a clear safe result", async () => {
  const f = fixture();
  try {
    f.fetch((url) => Promise.resolve(new Response(url.endsWith(".md5") ?
      `${createHash("md5").update(f.archive()).digest("hex")}  ${IPS_ARCHIVE_NAME}\n` : new Uint8Array(f.archive()))));
    expect(await f.update()).toMatchObject({ outcome: "applied" });
    f.setArchive(gzipSync(tarArchive(tarEntry(Buffer.from(rules)), tarEntry(Buffer.from("secret rule text"), { name: "secret-filename" }))));
    const failure = await f.update();
    expect(failure).toMatchObject({ outcome: "failed", error: "IPS archive must contain exactly one entry and zero trailing blocks" });
    expect(JSON.stringify(failure)).not.toContain("secret"); expect(f.files.readText(f.active)).toBe(rules);
    expect(f.commands).toHaveLength(1); expect(f.reloads()).toBe(1);
  } finally { f.cleanup(); }
});

test("IPS unchanged detection compares archive metadata; changed packaging and a missing active file revalidate", async () => {
  const f = fixture();
  try {
    expect(await f.update()).toMatchObject({ outcome: "applied" });
    f.setArchive(gzipSync(Buffer.concat([tarArchive(tarEntry(Buffer.from(rules))), Buffer.alloc(512)])));
    expect(await f.update()).toMatchObject({ outcome: "applied" }); expect(f.commands).toHaveLength(2);
    expect(await f.update()).toMatchObject({ outcome: "unchanged" }); expect(f.commands).toHaveLength(2);
    f.files.remove(f.active);
    expect(await f.update()).toMatchObject({ outcome: "applied" }); expect(f.commands).toHaveLength(3);
  } finally { f.cleanup(); }
});

test("IPS metadata written before the correction is validated once and gains an archive digest", async () => {
  const f = fixture(); f.files.writeText(f.active, rules);
  f.db.execute("INSERT INTO settings(key, value, updated_at) VALUES ('security.ips_rules', ?, ?)",
    [JSON.stringify({ count: 1, updatedAt: f.now().toISOString() }), f.now().toISOString()]);
  try {
    const result = await f.update(); expect(result.outcome).toBe("applied"); expect(result).not.toHaveProperty("archiveDigest");
    expect(await f.update()).toMatchObject({ outcome: "unchanged" }); expect(f.commands).toHaveLength(1);
  } finally { f.cleanup(); }
});

test("IPS rollback restores the previous archive digest so a rejected candidate remains retryable", async () => {
  const f = fixture();
  try {
    await f.update();
    const before = f.db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.ips_rules'")[0]!.value;
    f.body(rules.replace("1000001", "1000002")); f.failReloads(2);
    expect(await f.update()).toMatchObject({ outcome: "rolled_back" }); expect(f.files.readText(f.active)).toBe(rules);
    expect(f.db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.ips_rules'")[0]!.value).toBe(before);
    expect(await f.update()).toMatchObject({ outcome: "applied" }); expect(f.commands).toHaveLength(3);
  } finally { f.cleanup(); }
});

test("IPS failed reload restores the previous file and reloads it, including the first-install empty state", async () => {
  for (const previous of [null, "old rules\n"]) {
    const f = fixture(); if (previous) f.files.writeText(f.active, previous); f.failReloads(1);
    try {
      expect(await f.update()).toMatchObject({ outcome: "rolled_back", running: true });
      expect(f.reloads()).toBe(2);
      expect(f.files.exists(f.active) ? f.files.readText(f.active) : null).toBe(previous);
      expect(f.db.query("SELECT value FROM settings WHERE key = 'security.ips_rules'")[0]?.value).toBe('{"count":0,"updatedAt":null}');
    } finally { f.cleanup(); }
  }
});

test("IPS failed compensation reports failed and preserves restored bytes", async () => {
  const f = fixture(); f.files.writeText(f.active, "old rules\n"); f.failReloads(2);
  try { expect(await f.update()).toMatchObject({ outcome: "failed" }); expect(f.files.readText(f.active)).toBe("old rules\n"); }
  finally { f.cleanup(); }
});

test("IPS database failure compensates the file and running engine", async () => {
  const f = fixture(); f.files.writeText(f.active, "old rules\n");
  f.db.execute("CREATE TRIGGER fail_ips_metadata BEFORE INSERT ON settings WHEN NEW.key = 'security.ips_rules' BEGIN SELECT RAISE(ABORT, 'private'); END");
  try { expect(await f.update()).toMatchObject({ outcome: "failed" }); expect(f.files.readText(f.active)).toBe("old rules\n"); expect(f.reloads()).toBe(2); }
  finally { f.cleanup(); }
});

test("IPS shares its manual/automatic lock and rechecks activation authorization", async () => {
  const f = fixture(); let release: (() => void) | undefined;
  f.guard(() => new Promise<void>((resolve) => { release = resolve; }));
  const work = f.update();
  try {
    expect(await f.service.update().catch((error: unknown) => error)).toMatchObject({ status: 409 });
    for (let i = 0; i < 50 && !release; i++) await new Promise((resolve) => setTimeout(resolve, 1));
    release?.(); expect((await work).outcome).toBe("applied");
    f.body(rules.replace("1000001", "1000002")); f.guard(() => Promise.reject(new Error("Permission revoked")));
    expect((await f.update()).outcome).toBe("failed"); expect(f.files.readText(f.active)).toBe(rules);
  } finally { release?.(); await work; f.cleanup(); }
});

test("IPS cancellation interrupts bounded download and never publishes", async () => {
  const f = fixture(); let cancelled = false;
  f.fetch(() => Promise.resolve(new Response(new ReadableStream({ cancel() { cancelled = true; } }))));
  try {
    expect(await f.service.update({ signal: AbortSignal.timeout(20) }).catch(String)).toContain("cancelled");
    expect(cancelled).toBe(true); expect(f.files.exists(f.active)).toBe(false);
  } finally { f.cleanup(); }
});

test("IPS scheduler uses the hub hour and jitter and reports counts through the existing event and audit paths", async () => {
  const f = fixture(); f.absent();
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24, autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: true } } }, () => {});
  let on = true;
  const scheduler = createUpdatesScheduler({ ...f, ipsEnabled: () => on, operations: {
    hub: () => Promise.resolve({ outcome: "unchanged" }), geoip: () => Promise.resolve({ outcome: "unchanged" }), cloudflare: () => Promise.resolve({ outcome: "unchanged" }),
    ips: (signal) => f.service.update({ signal }),
  } });
  try {
    scheduler.start();
    const next = scheduler.nextRunAt(); expect(next.find((job) => job.job === "ips")?.at).toBe(next.find((job) => job.job === "hub")?.at);
    await f.advance(3600000); await new Promise((resolve) => setTimeout(resolve, 20)); await f.flush();
    expect(f.events.list({ page: 1, perPage: 10 }).items[0]).toMatchObject({ type: "data_update_applied", data: { item: "ips", count: 1, running: false } });
    expect(f.db.query("SELECT action, actor_type FROM audit_log WHERE action = 'updates.auto_apply.ips'")).toEqual([{ action: "updates.auto_apply.ips", actor_type: "system" }]);
    f.setArchive(gzipSync(tarArchive(tarEntry(Buffer.from(rules)), tarEntry(Buffer.from(rules)))));
    await f.advance(86400000); await new Promise((resolve) => setTimeout(resolve, 20)); await f.flush();
    expect(f.events.list({ page: 1, perPage: 10, type: "data_update_rolled_back" }).items[0]).toMatchObject({
      data: { item: "ips", outcome: "failed", reason: "IPS archive must contain exactly one entry and zero trailing blocks" },
    });
    expect(f.files.readText(f.active)).toBe(rules);
    on = false; await f.advance(600000); expect(scheduler.nextRunAt().find((job) => job.job === "ips")?.at).toBeNull();
    on = true; await f.advance(600000); expect(scheduler.nextRunAt().find((job) => job.job === "ips")?.at).not.toBeNull();
    f.settings.patch({ updates: { autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: false } } }, () => {});
    expect(scheduler.nextRunAt().find((job) => job.job === "ips")?.at).toBeNull();
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("automatic IPS operation guards its toggle again immediately before activation", async () => {
  const f = await securityFixture(); f.areas.security.ips.set(true);
  try {
    let ran = false;
    const operations = createUpdateOperations({ ...f, security: { ...f.areas.security,
      ips: { ...f.areas.security.ips, update: async (options) => {
        ran = true; f.areas.settings.patch({ updates: { autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: false } } }, () => {});
        await options?.beforeActivate?.(); return { outcome: "applied", running: false, count: 1, updatedAt: null };
      } } }, intel: f.areas.intel, engine: f.areas.engine, dataDir: f.config.dataDir });
    expect(await operations.ips(new AbortController().signal).catch(String)).toContain("disabled"); expect(ran).toBe(true);
    f.areas.settings.patch({ updates: { autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: true } } }, () => {});
    ran = false; f.areas.security.ips.set(false);
    expect(await operations.ips(new AbortController().signal).catch(String)).toContain("disabled"); expect(ran).toBe(false);
  } finally { f.cleanup(); }
});
