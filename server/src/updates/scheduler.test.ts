import { expect, test } from "bun:test";
import { SecurityAuditActionSchema } from "@npc/shared";
import { ApiError } from "../hosts/http";
import { createUpdatesScheduler, hubJitter, jobLimits, nextHubTime } from "./scheduler";
import type { Job, UpdateOperations, UpdateResult } from "./scheduler";
import { updatesFixture } from "./testing";

const MINUTE = 60000, DAY = 86400000;
function fakeOperations() {
  const calls: Job[] = [];
  const replies = new Map<Job, UpdateResult>();
  const call = (job: Job): Promise<UpdateResult> => { calls.push(job); return Promise.resolve(replies.get(job) ?? { outcome: "applied" }); };
  const operations: UpdateOperations = { ips: () => call("ips"), hub: () => call("hub"), geoip: () => call("geoip"), cloudflare: () => call("cloudflare") };
  return { calls, replies, operations };
}

test("hub jitter spans +/- 0–15 minutes and uses local calendar hours through both DST transitions", () => {
  expect(hubJitter(0)).toBe(-15 * MINUTE); expect(hubJitter(.5)).toBe(0); expect(hubJitter(1)).toBe(15 * MINUTE);
  const previous = process.env.TZ;
  try {
    process.env.TZ = "America/New_York";
    const spring = nextHubTime(new Date("2026-03-07T10:00:00Z"), 4, 0);
    expect(spring.toISOString()).toBe("2026-03-08T08:00:00.000Z"); expect(spring.getHours()).toBe(4);
    expect(nextHubTime(new Date("2026-03-07T10:00:00Z"), 2, 0).toISOString()).toBe("2026-03-08T07:00:00.000Z");
    expect(nextHubTime(new Date("2026-10-31T10:00:00Z"), 4, 0).toISOString()).toBe("2026-11-01T09:00:00.000Z");
    const first = nextHubTime(new Date("2026-11-01T04:00:00Z"), 1, 0);
    expect(nextHubTime(first, 1, 0).getDate()).toBe(2);
    expect(nextHubTime(new Date("2026-10-30T04:00:00Z"), 0, 15 * MINUTE).toISOString()).toBe("2026-10-30T04:15:00.000Z");
    expect(nextHubTime(new Date("2026-10-30T04:00:00Z"), 0, -15 * MINUTE).toISOString()).toBe("2026-10-31T03:45:00.000Z");
  } finally { if (previous === undefined) delete process.env.TZ; else process.env.TZ = previous; }
});

test("start defers 2–5 minutes, is idempotent, keeps one unref timer, and stop cancels it", async () => {
  for (const random of [0, .5, 1]) {
    const f = updatesFixture(undefined, random), fake = fakeOperations();
    const scheduler = createUpdatesScheduler({ ...f, ...fake });
    try {
      scheduler.start(); scheduler.start(); expect(f.timers.size).toBe(1); expect(f.unrefs()).toBe(1);
      const delay = (2 + 3 * random) * MINUTE;
      expect([...f.timers.values()][0]!.at - f.now().getTime()).toBe(delay);
      await f.advance(delay - 1); expect(fake.calls).toEqual([]);
      await f.advance(1); expect(fake.calls).toEqual(["geoip", "cloudflare"]);
      expect(f.timers.size).toBe(1);
      await scheduler.stop(); await f.advance(DAY); expect(fake.calls).toEqual(["geoip", "cloudflare"]); expect(f.timers.size).toBe(0);
    } finally { await scheduler.stop(); f.cleanup(); }
  }
});

test("settings patches gate every job immediately and enabling schedules hub/day normally, Cloudflare on the next tick", async () => {
  const f = updatesFixture(), fake = fakeOperations();
  f.settings.patch({ updates: { autoApply: { hubRules: false, geoip: false, cloudflare: false, ipsRules: false } } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(5 * MINUTE); expect(fake.calls).toEqual([]);
    f.settings.patch({ updates: { hubHour: (f.now().getHours() + 2) % 24, autoApply: { hubRules: true, geoip: true, cloudflare: true, ipsRules: false } } }, () => {});
    expect(scheduler.nextRunAt().filter((state) => state.job !== "ips").every((state) => state.at !== null)).toBe(true);
    await f.advance(0); expect(fake.calls).toEqual(["cloudflare"]);
    const next = scheduler.nextRunAt();
    expect(Date.parse(next.find((item) => item.job === "geoip")!.at!) - f.now().getTime()).toBe(DAY);
    await f.advance(3 * 3600000); expect(fake.calls).toContain("hub"); expect(fake.calls).not.toContain("geoip");
    f.settings.patch({ security: { geoip: { enabled: false }, trustedProxies: { manual: [], cloudflare: false } } }, () => {});
    expect(scheduler.nextRunAt().filter((state) => state.job !== "hub").every((state) => state.at === null)).toBe(true);
    await f.advance(DAY); expect(fake.calls).not.toContain("geoip"); expect(fake.calls.filter((job) => job === "cloudflare")).toHaveLength(1);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("hub hour changes re-arm synchronously and daily, GeoIP daily, Cloudflare weekly cadences hold", async () => {
  const f = updatesFixture(), fake = fakeOperations();
  const scheduler = createUpdatesScheduler({ ...f, ...fake, onChange: f.settings.onChange });
  try {
    scheduler.start(); await f.advance(5 * MINUTE);
    const hour = (f.now().getHours() + 1) % 24;
    f.settings.patch({ updates: { hubHour: hour } }, () => {});
    expect(new Date(scheduler.nextRunAt().find((item) => item.job === "hub")!.at!).getHours()).toBe(hour);
    expect(f.timers.size).toBe(1);
    await f.advance(7 * DAY);
    expect(fake.calls.filter((job) => job === "hub")).toHaveLength(7);
    expect(fake.calls.filter((job) => job === "geoip")).toHaveLength(8);
    expect(fake.calls.filter((job) => job === "cloudflare")).toHaveLength(2);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("policy safety net re-reads after ten minutes without a hook and job ticks do not poll policy", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let reads = 0;
  f.settings.patch({ updates: { autoApply: { hubRules: false, geoip: false, cloudflare: false, ipsRules: false } } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake, settings: { read() { reads++; return f.settings.read(); } } });
  try {
    scheduler.start(); expect(reads).toBe(1);
    f.settings.patch({ updates: { autoApply: { hubRules: false, geoip: false, cloudflare: true, ipsRules: false } } }, () => {});
    await f.advance(10 * MINUTE - 1); expect(reads).toBe(1); expect(fake.calls).toEqual([]);
    await f.advance(1); expect(reads).toBe(2); expect(fake.calls).toEqual(["cloudflare"]);
    await f.advance(10 * MINUTE - 1); expect(reads).toBe(2);
    await f.advance(1); expect(reads).toBe(3);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("start subscribes once, irrelevant sections do not read policy, stop unsubscribes, restart subscribes again", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let subscriptions = 0, removals = 0, reads = 0;
  const scheduler = createUpdatesScheduler({ ...f, ...fake,
    settings: { read() { reads++; return f.settings.read(); } },
    onChange(listener) { subscriptions++; const unsubscribe = f.settings.onChange(listener); return () => { removals++; unsubscribe(); }; },
  });
  try {
    scheduler.start(); scheduler.start(); expect(subscriptions).toBe(1); expect(reads).toBe(1);
    const timer = [...f.timers.keys()][0];
    f.settings.patch({ notifications: { wafDigest: false }, nginx: { publicHttpsPort: 8443 } }, () => {});
    expect(reads).toBe(1); expect([...f.timers.keys()][0]).toBe(timer);
    f.settings.patch({ security: { geoip: { enabled: false } } }, () => {});
    expect(reads).toBe(2); expect(scheduler.nextRunAt().find((state) => state.job === "geoip")?.at).toBeNull();
    await scheduler.stop(); await scheduler.stop(); expect(removals).toBe(1);
    f.settings.patch({ updates: { hubHour: 7 } }, () => {});
    expect(reads).toBe(2); expect(f.timers.size).toBe(0);
    scheduler.start(); expect(subscriptions).toBe(2); expect(reads).toBe(3); expect(f.timers.size).toBe(1);
    await scheduler.stop(); expect(removals).toBe(2);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("a settings patch cancels active work immediately without a policy polling tick or failure event", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let signal: AbortSignal | undefined;
  fake.operations.geoip = (input) => new Promise((_resolve, reject) => {
    signal = input; input.addEventListener("abort", () => reject(new Error("cancelled")), { once: true });
  });
  const scheduler = createUpdatesScheduler({ ...f, ...fake, onChange: f.settings.onChange });
  try {
    scheduler.start(); await f.advance(3.5 * MINUTE); expect(signal?.aborted).toBe(false);
    f.settings.patch({ updates: { autoApply: { hubRules: true, geoip: false, cloudflare: true, ipsRules: false } } }, () => {});
    expect(signal?.aborted).toBe(true); await f.advance(0);
    expect(f.db.query("SELECT * FROM events WHERE type = 'data_update_rolled_back'")).toHaveLength(0);
    expect(String(f.db.query("SELECT diff FROM audit_log WHERE action = 'updates.auto_apply.geoip'")[0]?.diff)).toContain('"outcome":"cancelled"');
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("an early jittered hub run cannot draw a later offset and run twice on the same day", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let draws = 0;
  f.clock.random = () => ++draws <= 2 ? 0 : 1;
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24 } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(2 * 3600000);
    expect(fake.calls.filter((job) => job === "hub")).toHaveLength(1);
    await f.advance(23 * 3600000);
    expect(fake.calls.filter((job) => job === "hub")).toHaveLength(2);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("hub shares manual conflict handling, skips without failure and retries exactly ten minutes later", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let busy = true, attempts = 0;
  fake.operations.hub = () => { attempts++; if (busy) return Promise.reject(new ApiError(409, "conflict", "busy")); return Promise.resolve({ outcome: "applied" }); };
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24 } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(3600000); expect(attempts).toBe(1);
    expect(f.db.query("SELECT * FROM events WHERE key LIKE '%:hub:%'")).toHaveLength(0);
    busy = false; await f.advance(10 * MINUTE - 1); expect(attempts).toBe(1);
    await f.advance(1); expect(attempts).toBe(2);
    expect(f.db.query("SELECT action, actor_type FROM audit_log WHERE action = 'updates.auto_apply.hub'"))
      .toEqual([{ action: "updates.auto_apply.hub", actor_type: "system" }]);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("success, new CVE patches, rollback and thrown failures become safe persisted events and system audits", async () => {
  const f = updatesFixture(), fake = fakeOperations();
  fake.replies.set("hub", { outcome: "applied", changed: ["crowdsecurity/vpatch-CVE-2026-12345"], cveRules: ["crowdsecurity/vpatch-CVE-2026-12345"] });
  fake.replies.set("geoip", { outcome: "applied", edition: "2026-10" });
  fake.replies.set("cloudflare", { outcome: "rolled_back" });
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24 } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(3600000);
    expect(f.db.query("SELECT type, severity FROM events ORDER BY id")).toEqual([
      { type: "data_update_applied", severity: "low" }, { type: "data_update_rolled_back", severity: "high" },
      { type: "hub_rules_updated", severity: "high" }, { type: "data_update_applied", severity: "low" },
    ]);
    expect(f.events.list({ page: 1, perPage: 50, type: "data_update_applied" }).items.find((row) => row.key.includes(":geoip:"))?.body).toContain("2026-10");
    const hub = f.events.list({ page: 1, perPage: 50, type: "hub_rules_updated" }).items[0];
    expect(hub?.data.newCvePatches).toBe(true);
    expect(f.db.query("SELECT actor_type, actor_id, action FROM audit_log")).toEqual([
      { actor_type: "system", actor_id: null, action: "updates.auto_apply.geoip" },
      { actor_type: "system", actor_id: null, action: "updates.auto_apply.cloudflare" },
      { actor_type: "system", actor_id: null, action: "updates.auto_apply.hub" },
    ]);
    for (const job of ["hub", "geoip", "cloudflare"]) expect(SecurityAuditActionSchema.safeParse(`updates.auto_apply.${job}`).success).toBe(true);
    fake.operations.geoip = () => Promise.reject(new Error("secret=do-not-log"));
    await f.advance(DAY);
    expect(f.events.list({ page: 1, perPage: 50, type: "data_update_rolled_back" }).items.some((row) => row.key.includes(":geoip:"))).toBe(true);
    expect(JSON.stringify(f.db.query("SELECT * FROM events")) + f.lines.join("")).not.toContain("do-not-log");
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("ordinary hub updates are low severity; unchanged Cloudflare lists produce no event", async () => {
  const f = updatesFixture(), fake = fakeOperations();
  fake.replies.set("cloudflare", { outcome: "unchanged" });
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24 } }, () => {});
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(3600000);
    expect(f.db.query("SELECT severity FROM events WHERE type = 'hub_rules_updated'")).toEqual([{ severity: "low" }]);
    expect(f.db.query("SELECT * FROM events WHERE key LIKE '%:cloudflare:%'")).toHaveLength(0);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("deadline aborts a hung job; stop aborts immediately, cancels timers, and never starts overlapping work", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let aborted = false, release: (() => void) | undefined;
  fake.operations.geoip = (signal) => new Promise((resolve) => {
    signal.addEventListener("abort", () => { aborted = true; }, { once: true }); release = () => resolve({ outcome: "unchanged" });
  });
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(3.5 * MINUTE + jobLimits.geoip);
    expect(aborted).toBe(true); expect(fake.calls).toEqual([]);
    expect(f.db.query("SELECT * FROM events WHERE type = 'data_update_rolled_back'")).toHaveLength(1);
    const start = performance.now(); await scheduler.stop(); expect(performance.now() - start).toBeLessThan(2000);
    expect(f.timers.size).toBe(0); release?.(); await f.flush(); expect(fake.calls).toEqual([]);
  } finally { release?.(); await scheduler.stop(); f.cleanup(); }
});

test("stop cancels an in-flight cooperative operation within two seconds, audits it as cancelled and raises no failure event", async () => {
  const f = updatesFixture(), fake = fakeOperations(); let aborted = false;
  fake.operations.geoip = (signal) => new Promise((_resolve, reject) => signal.addEventListener("abort", () => { aborted = true; reject(new Error("private")); }, { once: true }));
  const scheduler = createUpdatesScheduler({ ...f, ...fake });
  try {
    scheduler.start(); await f.advance(3.5 * MINUTE);
    const start = performance.now(); await scheduler.stop(); expect(performance.now() - start).toBeLessThan(2000);
    expect(aborted).toBe(true); expect(f.timers.size).toBe(0);
    expect(f.db.query("SELECT action FROM audit_log")).toEqual([{ action: "updates.auto_apply.geoip" }]);
    expect(String(f.db.query("SELECT diff FROM audit_log")[0]?.diff)).toContain('"outcome":"cancelled"');
    expect(f.db.query("SELECT * FROM events WHERE type IN ('data_update_rolled_back', 'data_update_applied')")).toHaveLength(0);
    expect(f.lines.some((line) => line.includes("Automatic update cancelled"))).toBe(true);
  } finally { await scheduler.stop(); f.cleanup(); }
});
