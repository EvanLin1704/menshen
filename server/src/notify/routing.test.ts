import { expect, test } from "bun:test";
import { createRouting, deliveryPlan } from "./routing";
import { createNotifyArea } from "./area";
import { quietEnd, nextDigestTime } from "./time";
import { notifyFixture, telegramInput, settle } from "./testing";

test("routing matrix applies threshold, off, digest, quiet hours and critical override", () => {
  const f = notifyFixture("2026-10-30T23:00:00.000Z");
  try {
    const channel = f.channels.create({ ...telegramInput, threshold: "high", quietFrom: 1320, quietTo: 420 });
    const high = f.emit();
    expect(deliveryPlan(channel, high, f.clock.now(), "UTC")).toEqual({ kind: "immediate", at: new Date("2026-10-31T07:00:00.000Z") });
    expect(deliveryPlan(channel, { ...high, severity: "critical" }, f.clock.now(), "UTC")).toEqual({ kind: "immediate", at: f.clock.now() });
    expect(deliveryPlan(channel, { ...high, severity: "medium" }, f.clock.now()).kind).toBe("off");
    expect(deliveryPlan({ ...channel, enabled: false }, high, f.clock.now()).kind).toBe("off");
    expect(deliveryPlan({ ...channel, routing: { ...channel.routing, config_drift: "off" } }, high, f.clock.now()).kind).toBe("off");
    expect(deliveryPlan({ ...channel, routing: { ...channel.routing, config_drift: "digest" } }, high, f.clock.now()).kind).toBe("digest");
    expect(deliveryPlan({ ...channel, threshold: "low" }, { ...high, type: "advisory", severity: "medium" }, f.clock.now()).kind).toBe("digest");
    expect(deliveryPlan(channel, { ...high, type: "hub_rules_updated", data: { newCvePatches: true } }, f.clock.now()).kind).toBe("immediate");
    expect(deliveryPlan({ ...channel, routing: { ...channel.routing, hub_rules_updated: "off" } }, { ...high, type: "hub_rules_updated", data: { cveRules: ["CVE-2026-1111"] } }, f.clock.now()).kind).toBe("off");
  } finally { f.cleanup(); }
});

test("quiet windows use local timezone, exact endpoints, crossing midnight and DST", () => {
  const channel = { quietFrom: 1320, quietTo: 420 };
  expect(quietEnd(channel, new Date("2026-10-30T14:00:00Z"), "Asia/Taipei")?.toISOString()).toBe("2026-10-30T23:00:00.000Z");
  expect(quietEnd(channel, new Date("2026-10-30T23:00:00Z"), "Asia/Taipei")).toBeNull();
  expect(quietEnd(channel, new Date("2026-10-30T13:59:00Z"), "Asia/Taipei")).toBeNull();
  expect(quietEnd({ quietFrom: 60, quietTo: 120 }, new Date("2026-10-30T01:00:00Z"), "UTC")?.toISOString()).toBe("2026-10-30T02:00:00.000Z");
  expect(quietEnd({ quietFrom: 60, quietTo: 60 }, new Date("2026-10-30T01:00:00Z"), "UTC")).toBeNull();
  expect(quietEnd({ quietFrom: null, quietTo: null }, new Date(), "UTC")).toBeNull();
  expect(quietEnd(channel, new Date("2026-03-08T06:00:00Z"), "America/New_York")?.toISOString()).toBe("2026-03-08T11:00:00.000Z");
  const first = nextDigestTime({ id: 1, digestHour: 8 }, new Date("2026-10-30T00:00:00Z"), "Asia/Taipei");
  expect(first.getTime()).toBeGreaterThanOrEqual(Date.parse("2026-10-30T00:00:00Z"));
  expect(first.getTime()).toBeLessThanOrEqual(Date.parse("2026-10-30T00:15:00Z"));
  const gap = nextDigestTime({ id: 2, digestHour: 2 }, new Date("2026-03-08T05:00:00Z"), "America/New_York");
  expect(gap.getTime()).toBeGreaterThanOrEqual(Date.parse("2026-03-08T07:00:00Z"));
  expect(gap.getTime()).toBeLessThanOrEqual(Date.parse("2026-03-08T07:15:00Z"));
});

test("fresh bus events dedupe by channel/key/day and digest markings persist", async () => {
  const f = notifyFixture();
  try {
    const immediate = f.channels.create(telegramInput);
    const digest = f.channels.create({ ...telegramInput, name: "Digest", routing: { ...telegramInput.routing, config_drift: "digest" } });
    const route = createRouting({ channels: f.channels, outbox: f.outbox, now: f.clock.now, settings: () => f.settings.read().notifications, renderOptions: () => ({}) });
    const unsubscribe = f.events.subscribe(route);
    const first = f.emit(); f.emit(); route(first, true);
    expect(f.outbox.list({}).total).toBe(2); expect(f.events.get(first.id)?.occurrences).toBe(2);
    const rows = f.db.query<{ channel_id: number; dedupe_key: string; payload: string; next_attempt_at: string | null }>("SELECT * FROM outbox ORDER BY channel_id");
    expect(rows[0]).toMatchObject({ channel_id: immediate.id, dedupe_key: `${immediate.id}:${first.key}` });
    expect(rows[1]).toMatchObject({ channel_id: digest.id, payload: '{"kind":"pending"}', next_attempt_at: null });
    await f.clock.advance(86400000); f.emit(); expect(f.outbox.list({}).total).toBe(4);
    unsubscribe();
  } finally { f.cleanup(); }
});

test("area subscribes on creation and reads current global settings for WAF and login gates", async () => {
  const f = notifyFixture();
  const area = createNotifyArea({ ...f, now: f.clock.now, deliver: () => Promise.resolve(), zone: "UTC" });
  try {
    area.channels.create({ ...telegramInput, routing: { ...telegramInput.routing, config_drift: "digest" } });
    f.settings.patch({ notifications: { defaultThreshold: "medium", wafDigest: false, loginAnomalies: false } }, () => {});
    expect(area.channels.defaults()).toEqual({ threshold: "medium" });
    for (const type of ["waf_digest", "login_failed_burst", "login_new_admin_ip"] as const) f.emit({ type });
    expect(area.outbox.list({}).total).toBe(0);
    f.emit(); expect(area.outbox.list({}).total).toBe(1);
    f.settings.patch({ notifications: { wafDigest: true, loginAnomalies: true } }, () => {});
    f.emit({ type: "waf_digest", subject: "enabled" }); f.emit({ type: "login_failed_burst", subject: "enabled" });
    await settle(); expect(area.outbox.list({}).total).toBe(3);
  } finally { await area.stop(); f.cleanup(); }
});
