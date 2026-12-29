import { expect, test } from "bun:test";
import { createRenewalScheduler } from "./scheduler";
import type { RenewalClock } from "./scheduler";
import { acme, custom, setupFixture, admin, result } from "./testing/fixture";
import { DAY } from "./types";

test("startup checks only due ACME rows, schedules the next jittered day, serializes manual/scheduled renewals and stops", async () => {
  const f = setupFixture();
  try {
    const item = await f.service.request(acme, admin);
    await f.service.request(custom, admin);
    const due = new Date(f.now().getTime() + DAY);
    f.setTime(due);
    let active = 0, peak = 0, reloads = 0;
    f.setBehavior(async () => {
      active++; peak = Math.max(peak, active);
      await Promise.resolve(); active--; return result;
    });
    let callback: (() => void) | undefined;
    let delay = 0;
    let cleared = false;
    const clock: RenewalClock = { now: f.now,
      setTimeout(fn, ms) { callback = fn; delay = ms; return 13; },
      clearTimeout(timer) { expect(timer).toBe(13); cleared = true; },
    };
    const scheduler = createRenewalScheduler({ service: f.service, reload: () => { reloads++; return Promise.resolve(true); }, logger: f.logger,
      now: f.now, clock, jitterMinute: () => 17 });
    await scheduler.start();
    expect(reloads).toBe(1);
    expect(delay).toBe(DAY + 17 * 60000);
    expect(scheduler.nextRunAt()).toBe("2026-11-01T12:17:00.000Z");
    await scheduler.start();
    expect(reloads).toBe(1);
    await scheduler.check();
    expect(reloads).toBe(1);
    await Promise.all([scheduler.renew(item.id), scheduler.renew(item.id)]);
    expect(peak).toBe(1);
    expect(reloads).toBe(3);
    f.setTime(new Date("2026-11-01T12:17:00.000Z"));
    callback?.();
    await scheduler.check();
    expect(reloads).toBe(4);
    scheduler.stop();
    expect(cleared).toBe(true);
    expect(scheduler.nextRunAt()).toBeNull();
  } finally { f.cleanup(); }
});
test("renewal failure is persisted/logged without reload, and reload refusal is persisted", async () => {
  const f = setupFixture();
  try {
    const item = await f.service.request(acme, admin);
    let reloads = 0;
    const scheduler = createRenewalScheduler({ service: f.service, reload: () => { reloads++; return Promise.resolve(false); }, logger: f.logger, now: f.now });
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 1, stderr: "failed renewal" }));
    expect((await scheduler.renew(item.id)).status).toBe("failed");
    expect(reloads).toBe(0);
    expect(f.logs.join(" ")).toContain("failed renewal");
    f.setBehavior(() => Promise.resolve(result));
    expect((await scheduler.renew(item.id)).lastError).toContain("reload failed");
    expect(reloads).toBe(1);
    expect(f.service.get(item.id, admin).lastError).toContain("reload failed");
  } finally { f.cleanup(); }
});
test("expiry within 30 days forces renewal while earlier checks keep ARI enabled", async () => {
  const f = setupFixture();
  try {
    const item = await f.service.request(acme, admin);
    await f.service.renew(item.id);
    expect(f.calls.at(-1)?.argv).not.toContain("--renew-force");
    expect(f.calls.at(-1)?.argv).not.toContain("--ari-disable");
    f.db.execute("UPDATE certificates SET not_after = ?, next_renewal_check_at = ? WHERE id = ?", [new Date(f.now().getTime() + DAY).toISOString(), f.now().toISOString(), item.id]);
    await f.service.renew(item.id);
    expect(f.calls.at(-1)?.argv).toContain("--renew-force");
  } finally { f.cleanup(); }
});
