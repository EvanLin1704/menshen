import { expect, test } from "bun:test";
import { join } from "node:path";
import { Hono } from "hono";
import { EventSchema, LoginResponseSchema, PasskeyLoginOptionsSchema, PasskeyRegistrationOptionsSchema, z } from "@npc/shared";
import type { Event } from "@npc/shared";
import type { EventBus, EventInput } from "./bus";
import * as emitters from "./emitters";
import { createConfigEngine } from "../nginx/engine";
import { createHostModelRepository } from "../nginx/model";
import { emptyModel } from "../nginx/fixtures";
import { NginxSupervisor } from "../supervisor/nginx";
import { CrowdsecSupervisor } from "../crowdsec/supervisor";
import type { ChildProcess, ProcessAdapter } from "../adapters/spawn";
import { createRenewalScheduler } from "../certs/scheduler";
import { setupFixture, acme, custom, admin, result } from "../certs/testing/fixture";
import { DAY } from "../certs/types";
import { fixture as authFixture, codeAt, cookieFrom, TEST_PASSWORD, TEST_SECRET } from "../auth/test-fixture";
import { createAuthArea } from "../auth/area";
import { createLockout } from "../auth/lockout";
import { checkStartupIntegrity, migrateCore } from "../main";
import { assertion, registration } from "../auth/passkeys/test-vectors";
import { createAreas, createAreaEvents } from "../app";
import { createEventBus } from "./bus";

function recordingBus() {
  const inputs: EventInput[] = [];
  let broken = false;
  const bus: EventBus = {
    emit(input) {
      if (broken) throw new Error("private bus diagnostics");
      inputs.push(input);
      return EventSchema.parse({ id: inputs.length, type: input.type, severity: input.severity, key: input.type,
        title: input.title, body: input.body ?? "", data: input.data ?? {}, occurrences: 1, delivery: "immediate",
        createdAt: "2026-10-30T00:00:00.000Z", lastSeenAt: "2026-10-30T00:00:00.000Z" });
    },
    subscribe: () => () => {}, list: () => ({ items: [], page: 1, perPage: 50, total: 0 }), get: () => null,
  };
  return { bus, inputs, fail() { broken = true; } };
}
const actor = { kind: "system", role: "admin", label: "Event tests" } as const;
const certificate = { id: 12, name: "Example", domainNames: ["example.test"] };
const user = { id: 7, email: "admin@example.test" };
const summary = { since: "2026-10-29T00:00:00.000Z", until: "2026-10-30T00:00:00.000Z",
  blocksPerHost: [{ host: "example.test", blocks: 4 }], topBannedSources: [{ source: "192.0.2.1", decisions: 2 }], newDecisions: 3, truncated: false, totalAlerts: 4 };

const helperCases: [() => EventInput, EventInput["type"], string, EventInput["severity"], Record<string, unknown>][] = [
  [() => emitters.configApplyFailed(3, "test", new Error("rejected")), "config_apply_failed", "nginx", "high", { generation: 3, trigger: "test", error: "rejected" }],
  [() => emitters.configRolledBack(4, "reload", "failed"), "config_rolled_back", "nginx", "high", { generation: 4, trigger: "reload", error: "failed" }],
  [() => emitters.configDrift(["http/host.conf"]), "config_drift", "nginx", "high", { files: ["http/host.conf"], total: 1 }],
  [() => emitters.supervisorRestart("nginx", 1, 1), "supervisor_restart", "nginx", "high", { process: "nginx", exitCode: 1, restarts: 1 }],
  [() => emitters.certificateRenewalFailed(certificate, "CA unavailable"), "certificate_renewal_failed", "12", "high", { certificateId: 12, error: "CA unavailable" }],
  [() => emitters.certificateExpiring(certificate, 6), "certificate_expiring", "12", "high", { certificateId: 12, daysLeft: 6 }],
  [() => emitters.loginFailedBurst(user.email, "192.0.2.1"), "login_failed_burst", user.email, "high", { email: user.email, address: "192.0.2.1" }],
  [() => emitters.loginNewAdminIp(user, "192.0.2.2"), "login_new_admin_ip", "7", "high", { userId: 7, address: "192.0.2.2" }],
  [() => emitters.secondFactorDisabled(user), "second_factor_disabled", "7", "high", { userId: 7, email: user.email }],
  [() => emitters.integrityCheckFailed(["bad page", "bad index"]), "integrity_check_failed", "database", "critical", { result: "bad page; bad index" }],
  [() => emitters.wafDigest(summary), "waf_digest", "waf", "low", { ...summary }],
];
for (const [build, type, subject, severity, data] of helperCases) {
  test(`${type} helper supplies its fields, severity and stable subject`, () => {
    const input = build();
    expect(input).toMatchObject({ type, subject, severity, data });
    expect(input.title.length).toBeGreaterThan(0); expect(input.body!.length).toBeGreaterThan(0);
    expect(recordingBus().bus.emit(input).type).toBe(type);
  });
}

test("every helper bounds hostile text in displayed fields, subjects and nested data", () => {
  const hostile = "\u0000\n\t\u001b\u202e" + '"\\'.repeat(10000);
  const cert = { ...certificate, name: hostile, domainNames: Array<string>(100).fill(hostile) }, account = { ...user, email: hostile };
  const inputs = [emitters.configApplyFailed(null, hostile, new Error(hostile)), emitters.configRolledBack(2, hostile, hostile),
    emitters.configDrift(Array<string>(1000).fill(hostile)), emitters.certificateRenewalFailed(cert, hostile), emitters.certificateExpiring(cert, 0),
    emitters.loginFailedBurst(hostile, hostile), emitters.loginNewAdminIp(account, hostile), emitters.secondFactorDisabled(account),
    emitters.integrityCheckFailed(Array<string>(100).fill(hostile)), emitters.wafDigest({ ...summary, since: hostile, until: hostile,
      blocksPerHost: Array.from({ length: 100 }, () => ({ host: hostile, blocks: 1 })), topBannedSources: Array.from({ length: 100 }, () => ({ source: hostile, decisions: 1 })) })];
  for (const input of inputs) {
    const strings = [input.title, input.body!, input.subject!, ...JSON.stringify(input.data).split(/[,{}]/)];
    expect(strings.every((value) => !/\p{C}/u.test(value))).toBe(true);
    expect(input.title.length).toBeLessThanOrEqual(200); expect(input.body!.length).toBeLessThanOrEqual(4000);
    expect(JSON.stringify(input.data).length).toBeLessThanOrEqual(16384);
    recordingBus().bus.emit(input);
  }
});

test("safe emission also isolates helper failures and skips event construction without a bus", () => {
  const f = setupFixture(), recorded = recordingBus();
  try {
    const build = () => { throw new Error("private helper details"); };
    expect(emitters.emitSafely(undefined, f.logger, build)).toBe(false); expect(f.logs).toHaveLength(0);
    expect(emitters.emitSafely(recorded.bus, f.logger, build)).toBe(false);
    expect(f.logs.join(" ")).toContain("Event emission failed"); expect(f.logs.join(" ")).not.toContain("private helper details");
  } finally { f.cleanup(); }
});

test("supervisor helper uses a bounded per-process ten-minute window, resets, and isolated instances", () => {
  let time = 0;
  const restart = emitters.createSupervisorRestart(() => time);
  expect(restart("nginx", null, 1).severity).toBe("high");
  time = 300_000; expect(restart("nginx", 1, 2).severity).toBe("high");
  time = 600_000; expect(restart("nginx", 1, 3).severity).toBe("critical");
  expect(restart("crowdsec", 1, 1).severity).toBe("high");
  time = 1_200_001; expect(restart("nginx", 1, 4).severity).toBe("high");
  expect(restart("nginx", 1, 1).severity).toBe("high");
  expect(emitters.createSupervisorRestart(() => time)("nginx", 1, 200).severity).toBe("high");
  expect(emitters.certificateExpiring(certificate, 0.99).severity).toBe("critical");
  expect(emitters.certificateExpiring(certificate, 1).severity).toBe("high");
});

test("engine emits once per failed result and rollback; drift emits only when it becomes detected", async () => {
  const f = setupFixture(), recorded = recordingBus(), model = emptyModel();
  let reject = false, refuseReload = false, worker = 10;
  const engine = createConfigEngine({ db: f.db, files: f.files, paths: f.config, logger: f.logger, events: recorded.bus,
    repository: { ...createHostModelRepository(f.db), load: () => structuredClone(model) }, verificationMs: 1,
    processes: { run: () => Promise.resolve({ ...result, exitCode: reject ? 1 : 0, stderr: reject ? "bad candidate" : "" }) },
    supervisor: { status: () => ({ running: true, pid: 1, restarts: 0, lastExitCode: null, since: null }), reload: () => {
      if (refuseReload) { refuseReload = false; return Promise.resolve(false); }
      worker++; return Promise.resolve(true);
    } }, observation: { prepare() {}, workers: () => [worker], errorLog: () => Buffer.alloc(0) } });
  try {
    expect((await engine.apply("before startup", actor)).status).toBe("failed");
    expect(recorded.inputs[0]).toMatchObject({ type: "config_apply_failed", data: { generation: null, trigger: "before startup" } });
    await engine.ensureInitialGeneration(); recorded.inputs.length = 0;
    model.defaultSite = { mode: "landing" }; reject = true;
    expect((await engine.apply("rejected", actor)).status).toBe("failed");
    expect(recorded.inputs).toHaveLength(1);
    expect(recorded.inputs[0]).toMatchObject({ type: "config_apply_failed", data: { generation: 2, trigger: "rejected", error: "nginx_rejected" } });
    reject = false; refuseReload = true;
    expect((await engine.apply("rollback", actor)).status).toBe("rolled_back");
    expect(recorded.inputs).toHaveLength(2);
    expect(recorded.inputs[1]).toMatchObject({ type: "config_rolled_back", data: { generation: 3, trigger: "rollback" } });
    f.files.writeText(join(f.config.dataDir, "nginx/gen-1/http/00-default.conf"), "tampered");
    expect(engine.status().drift.detected).toBe(true); engine.status();
    expect(recorded.inputs.filter((input) => input.type === "config_drift")).toHaveLength(1);
    expect(recorded.inputs.at(-1)?.data).toMatchObject({ files: ["http/00-default.conf"] });
    await engine.apply("repair", actor); expect(engine.status().drift.detected).toBe(false);
    f.files.writeText(join(f.config.dataDir, "nginx/gen-4/http/00-default.conf"), "tampered again");
    engine.status(); expect(recorded.inputs.filter((input) => input.type === "config_drift")).toHaveLength(2);
    recorded.fail(); expect(engine.status().drift.detected).toBe(true);
    reject = true; expect((await engine.apply("bus failure", actor)).status).toBe("failed");
    expect(f.logs.join(" ")).toContain("Event emission failed");
  } finally { engine.close(); f.cleanup(); }
});

for (const process of ["nginx", "crowdsec"] as const) {
  test(`${process} supervisor emits every restart, escalates the third, and ignores shutdown`, async () => {
    const recorded = recordingBus(), f = setupFixture();
    let finish: (() => void) | undefined;
    const processes: ProcessAdapter = { run: () => Promise.resolve(result), start() {
      let resolve!: (value: typeof result) => void;
      const child: ChildProcess = { pid: 123, exited: new Promise((done) => { resolve = done; }), kill() { resolve(result); } };
      finish = () => resolve({ ...result, exitCode: 9 }); return child;
    } };
    const options = { processes, logger: f.logger, events: recorded.bus, now: () => 1_000_000, backoffMs: 1, backoffCapMs: 1 };
    const supervisor = process === "nginx" ? new NginxSupervisor({ ...options, paths: f.config }) : new CrowdsecSupervisor({ ...options, paths: f.config });
    try {
      supervisor.start(); expect(recorded.inputs).toHaveLength(0);
      for (let restart = 1; restart <= 3; restart++) {
        finish!(); const deadline = performance.now() + 1000;
        while (supervisor.status().restarts < restart) {
          if (performance.now() > deadline) throw new Error("Restart timed out");
          await new Promise((resolve) => setTimeout(resolve, 2));
        }
      }
      expect(recorded.inputs.map((input) => input.severity)).toEqual(["high", "high", "critical"]);
      expect(recorded.inputs[2]).toMatchObject({ type: "supervisor_restart", subject: process, data: { process, exitCode: 9, restarts: 3 } });
      recorded.fail(); finish!(); await new Promise((resolve) => setTimeout(resolve, 10));
      expect(supervisor.status().restarts).toBe(4);
      expect(f.logs.join(" ")).toContain("Event emission failed");
      await supervisor.stop(); await new Promise((resolve) => setTimeout(resolve, 5));
      expect(supervisor.status().restarts).toBe(4);
    } finally { await supervisor.stop(); f.cleanup(); }
  });
}

test("scheduler emits returned/thrown renewal failures and reload failures; sweeps all expiring certificate kinds with daily dedupe", async () => {
  const f = setupFixture(), recorded = recordingBus();
  try {
    const item = await f.service.request(acme, admin), uploaded = await f.service.request(custom, admin);
    const scheduler = createRenewalScheduler({ service: f.service, reload: () => Promise.resolve(false), logger: f.logger, now: f.now, events: recorded.bus });
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 1, stderr: "CA failed" }));
    expect((await scheduler.renew(item.id)).status).toBe("failed");
    expect(recorded.inputs).toHaveLength(1);
    expect(recorded.inputs[0]).toMatchObject({ type: "certificate_renewal_failed", subject: String(item.id), data: { name: "ACME" } });
    f.setBehavior(() => Promise.resolve(result));
    expect((await scheduler.renew(item.id)).status).toBe("failed");
    expect(recorded.inputs).toHaveLength(2); expect(recorded.inputs[1]?.body).toContain("reload failed");
    const throwing = createRenewalScheduler({ ...f, service: { ...f.service, renew: () => Promise.reject(new Error("renew exploded")) },
      reload: () => Promise.resolve(true), events: recorded.bus });
    expect(await throwing.renew(item.id).then(() => "", (error: unknown) => String(error))).toContain("renew exploded");
    expect(recorded.inputs.at(-1)?.body).toBe("renew exploded");
    const bus = createEventBus({ db: f.db, logger: f.logger, now: f.now }); scheduler.connectEvents(bus);
    f.db.execute("UPDATE certificates SET not_after = ?, next_renewal_check_at = ?", [new Date(f.now().getTime() + 6.5 * DAY).toISOString(), new Date(f.now().getTime() + 10 * DAY).toISOString()]);
    await scheduler.check(); await scheduler.check();
    const events = bus.list({ page: 1, perPage: 50, type: "certificate_expiring" });
    expect(events.total).toBe(2); expect(events.items.map((event) => event.occurrences)).toEqual([2, 2]);
    expect(events.items.map((event) => event.data.certificateId).sort()).toEqual([item.id, uploaded.id]);
    f.setTime(new Date(f.now().getTime() + DAY)); await scheduler.check();
    expect(bus.list({ page: 1, perPage: 50, type: "certificate_expiring" }).total).toBe(4);
    f.db.execute("UPDATE certificates SET not_after = ?", [new Date(f.now().getTime() + 7 * DAY).toISOString()]);
    scheduler.connectEvents(recorded.bus); recorded.inputs.length = 0; await scheduler.check(); expect(recorded.inputs).toHaveLength(0);
    f.db.execute("UPDATE certificates SET status = 'revoked', not_after = ?", [f.now().toISOString()]);
    await scheduler.check(); expect(recorded.inputs).toHaveLength(0);
    recorded.fail(); expect((await scheduler.renew(item.id)).lastError).toContain("reload failed");
  } finally { f.cleanup(); }
});

function eventAuth(f: ReturnType<typeof authFixture>, recorded: ReturnType<typeof recordingBus>, enabled = () => true) {
  const area = createAuthArea({ ...f.deps, events: recorded.bus, loginAnomalies: enabled });
  const app = new Hono(); area.registerRoutes(app);
  return (path: string, data: unknown, ip = "192.0.2.10", headers: Record<string, string> = {}) => app.request(`http://localhost/api/v1/${path}`, {
    method: "POST", headers: { "Content-Type": "application/json", ...headers }, ...(data === undefined ? {} : { body: JSON.stringify(data) }),
  }, { requestIP: () => ({ address: ip }) });
}

test("lockouts emit at the fifth email failure and twentieth IP failure, once per lock, including after expiry; setting and bus failures are isolated", () => {
  const f = authFixture(), recorded = recordingBus();
  try {
    let enabled = true;
    const lockout = createLockout(f.db, f.now, { events: recorded.bus, logger: f.deps.logger, loginAnomalies: () => enabled });
    for (let i = 0; i < 5; i++) lockout.record("unknown@example.test", "192.0.2.9", false, "password");
    expect(recorded.inputs).toHaveLength(1); expect(recorded.inputs[0]).toMatchObject({ type: "login_failed_burst", data: { email: "unknown@example.test", address: "192.0.2.9" } });
    lockout.record("unknown@example.test", "192.0.2.9", false, "locked"); expect(recorded.inputs).toHaveLength(1);
    f.advance(15 * 60000 + 1);
    for (let i = 0; i < 5; i++) lockout.record("unknown@example.test", "192.0.2.9", false, "totp");
    expect(recorded.inputs).toHaveLength(2);
    for (let i = 0; i < 20; i++) lockout.record(`user${i}@example.test`, "192.0.2.20", false, "password");
    expect(recorded.inputs).toHaveLength(3); expect(lockout.isLocked("another@example.test", "192.0.2.20")).toBe(true);
    enabled = false;
    for (let i = 0; i < 5; i++) lockout.record("silent@example.test", "192.0.2.30", false, "password");
    expect(recorded.inputs).toHaveLength(3); expect(lockout.isLocked("silent@example.test", "192.0.2.30")).toBe(true);
    enabled = true; recorded.fail();
    for (let i = 0; i < 5; i++) lockout.record("broken@example.test", "192.0.2.40", false, "password");
    expect(lockout.isLocked("broken@example.test", "192.0.2.40")).toBe(true); expect(f.lines.join(" ")).toContain("Event emission failed");
  } finally { f.cleanup(); }
});

test("auth routes emit lockout, new admin IP (30-day audit history), and TOTP disable without including secrets", async () => {
  const f = authFixture(), recorded = recordingBus();
  try {
    const setup = await f.setup(); let enabled = true;
    const request = eventAuth(f, recorded, () => enabled);
    const login = (ip = "192.0.2.10", email = "admin@example.com", password = TEST_PASSWORD) => request("auth/login", { email, password }, ip);
    expect((await login()).status).toBe(200); expect(recorded.inputs).toHaveLength(1);
    expect(recorded.inputs[0]).toMatchObject({ type: "login_new_admin_ip", data: { userId: 1, address: "192.0.2.10" } });
    expect((await login()).status).toBe(200); expect(recorded.inputs).toHaveLength(1);
    expect((await login("192.0.2.11")).status).toBe(200); expect(recorded.inputs).toHaveLength(2);
    f.advance(30 * DAY); expect((await login()).status).toBe(200); expect(recorded.inputs).toHaveLength(2);
    f.advance(30 * DAY + 1); expect((await login()).status).toBe(200); expect(recorded.inputs).toHaveLength(3);
    const viewer = f.seed("viewer"); expect((await login("192.0.2.12", viewer.email)).status).toBe(200); expect(recorded.inputs).toHaveLength(3);
    enabled = false; expect((await login("192.0.2.13")).status).toBe(200); expect(recorded.inputs).toHaveLength(3);
    enabled = true; expect((await login("192.0.2.13")).status).toBe(200); expect(recorded.inputs).toHaveLength(3);
    for (let i = 0; i < 5; i++) expect((await login("192.0.2.14", "admin@example.com", "incorrect password")).status).toBe(401);
    expect(recorded.inputs.at(-1)?.type).toBe("login_failed_burst");
    f.advance(16 * 60000);
    f.db.execute("UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = NULL WHERE id = 1", [f.secrets.seal(TEST_SECRET, "users:1:totp")]);
    const before = recorded.inputs.length;
    const challenge = LoginResponseSchema.parse(await (await login("192.0.2.15")).json()); expect(challenge.kind).toBe("totp");
    expect(recorded.inputs).toHaveLength(before);
    if (challenge.kind !== "totp") throw new Error("Expected TOTP challenge");
    expect((await request("auth/totp", { challengeId: challenge.challengeId, code: codeAt(TEST_SECRET, f.now()) }, "192.0.2.15")).status).toBe(200);
    expect(recorded.inputs.at(-1)).toMatchObject({ type: "login_new_admin_ip", data: { address: "192.0.2.15" } });
    f.advance(30000);
    const headers = f.headers(1);
    expect((await request("auth/totp/disable", { password: TEST_PASSWORD, code: "wrong" }, "192.0.2.15", headers)).status).toBe(400);
    expect((await request("auth/totp/disable", { password: TEST_PASSWORD, code: codeAt(TEST_SECRET, f.now()) }, "192.0.2.15", headers)).status).toBe(204);
    expect(recorded.inputs.at(-1)).toMatchObject({ type: "second_factor_disabled", subject: "1" });
    expect(JSON.stringify(recorded.inputs)).not.toContain(TEST_PASSWORD); expect(JSON.stringify(recorded.inputs)).not.toContain(TEST_SECRET);
    recorded.fail(); expect((await login("192.0.2.16")).status).toBe(200);
    expect(f.lines.join(" ")).toContain("Event emission failed");
    expect(setup.session.user.id).toBe(1);
  } finally { f.cleanup(); }
}, 15000);

test("startup PRAGMA check emits critical diagnostics, treats all non-ok results as failures, and isolates bus failure", () => {
  const f = setupFixture(), recorded = recordingBus();
  try {
    expect(checkStartupIntegrity(f.db, recorded.bus, f.logger)).toBe(true); expect(recorded.inputs).toHaveLength(0);
    for (const rows of [[{ integrity_check: "bad index\u0000" }], [{ integrity_check: "ok" }, { integrity_check: "bad page" }], []]) {
      const db = { ...f.db, query: <T extends object>() => rows as T[] };
      expect(checkStartupIntegrity(db, recorded.bus, f.logger)).toBe(false);
    }
    expect(recorded.inputs).toHaveLength(3); expect(recorded.inputs[0]).toMatchObject({ type: "integrity_check_failed", severity: "critical", body: "bad index" });
    const db = { ...f.db, query() { throw new Error("private DB path"); } };
    expect(checkStartupIntegrity(db, recorded.bus, f.logger)).toBe(false);
    recorded.fail(); expect(checkStartupIntegrity(db, recorded.bus, f.logger)).toBe(false);
    expect(f.logs.join(" ")).not.toContain("private DB path");
  } finally { f.cleanup(); }
});

test("verified passkey admin logins emit a new IP once and share auth.login history with password logins", async () => {
  const f = authFixture(), recorded = recordingBus();
  try {
    migrateCore(f.db); await f.setup();
    const request = eventAuth(f, recorded);
    const headers = f.headers(1);
    const register = z.object({ challenge: z.string(), user: z.object({ id: z.string() }) }).parse(
      PasskeyRegistrationOptionsSchema.parse(await (await request("auth/passkeys/register/options", undefined, "192.0.2.10", headers)).json()));
    expect((await request("auth/passkeys/register/verify", registration(register.challenge), "192.0.2.10", headers)).status).toBe(201);
    expect(recorded.inputs).toHaveLength(0);
    for (let counter = 1; counter <= 2; counter++) {
      const optionsResponse = await request("auth/passkeys/login/options", undefined);
      const options = z.object({ challenge: z.string() }).parse(PasskeyLoginOptionsSchema.parse(await optionsResponse.json()));
      const response = await request("auth/passkeys/login/verify", assertion(options.challenge, register.user.id, { counter }), "192.0.2.10", { Cookie: cookieFrom(optionsResponse) });
      expect(response.status).toBe(200);
      expect(recorded.inputs).toHaveLength(1);
      expect(recorded.inputs[0]).toMatchObject({ type: "login_new_admin_ip", data: { userId: 1, address: "192.0.2.10" } });
    }
    expect((await request("auth/login", { email: "admin@example.com", password: TEST_PASSWORD })).status).toBe(200);
    expect(recorded.inputs).toHaveLength(1);
    expect(f.db.query("SELECT ip FROM audit_log WHERE action = 'auth.login'")).toEqual(Array.from({ length: 3 }, () => ({ ip: "192.0.2.10" })));
  } finally { f.cleanup(); }
});

test("createAreas exports/returns the shared bus before areas emit; scheduler gets the bus through existing area wiring", async () => {
  const f = setupFixture();
  let worker = 0;
  const events = createAreaEvents({ db: f.db, logger: f.logger, now: f.now }), seen: Event[] = [];
  events.subscribe((event) => { seen.push(event); });
  const areas = createAreas({ db: f.db, files: f.files, secrets: f.secrets, logger: f.logger, now: f.now,
    spawn: f.spawn, config: f.config, events }, { status: () => ({ running: true, pid: 1, restarts: 0, since: null, lastExitCode: null }),
    reload: () => { worker++; return Promise.resolve(true); } }, { verificationMs: 1,
    observation: { prepare() {}, errorLog: () => Buffer.alloc(0), workers: () => [worker] } });
  try {
    expect(areas.events).toBe(events);
    const app = new Hono(); areas.auth.registerRoutes(app);
    const existing = await f.service.request(custom, admin);
    f.db.execute("UPDATE certificates SET not_after = ? WHERE id = ?", [new Date(f.now().getTime() + DAY).toISOString(), existing.id]);
    await areas.certs.scheduler.check();
    expect(seen.some((event) => event.type === "certificate_expiring")).toBe(true);
    expect((await areas.engine.apply("before startup", actor)).status).toBe("failed");
    expect(seen.at(-1)?.type).toBe("config_apply_failed");
  } finally { areas.certs.scheduler.stop(); areas.engine.close(); areas.security.close(); f.cleanup(); }
});
