import { expect, test } from "bun:test";
import type { EventInput } from "../events/bus";
import { settle, notifyFixture, telegramInput, emailInput } from "../notify/testing";
import { createRouting } from "../notify/routing";
import { MessagePayloadSchema } from "../notify/outbox";
import { createHealthMonitor, STARTUP_GRACE_MS } from "./monitor";
import type { HealthResult, HealthTarget } from "./probe";
import { createHealthStore } from "./store";

const SECOND = 1000, MINUTE = 60 * SECOND, up: HealthResult = { error: null, httpStatus: 200 }, down: HealthResult = { error: "refused", httpStatus: null };

function monitorFixture() {
  const f = notifyFixture(), store = createHealthStore(f.db), results = new Map<string, HealthResult>(), probes: { at: number; key: string }[] = [], sent: EventInput[] = [];
  const row = (values: Record<string, unknown>) => ({ created_at: "2026-10-30T00:00:00Z", updated_at: "2026-10-30T00:00:00Z", owner_user_id: 1, enabled: 1, health_check: 1, ...values });
  const insert = (table: string, values: Record<string, unknown>) => {
    const fields = Object.entries(row(values)); f.db.execute(`INSERT INTO ${table}(${fields.map(([name]) => name).join(",")}) VALUES (${fields.map(() => "?").join(",")})`, fields.map(([, value]) => value));
  };
  const proxy = (id: number, values: Record<string, unknown> = {}) => insert("proxy_hosts", { id, domain_names: JSON.stringify([`*.site${id}.test`, `site${id}.test`]), forward_scheme: "http", forward_host: `app${id}`, forward_port: 3000, ...values });
  const stream = (id: number, values: Record<string, unknown> = {}) => insert("streams", { id, incoming_port: 3306, forwarding_host: "::1", forwarding_port: 3307, tcp_forwarding: 1, udp_forwarding: 0, ...values });
  const start = (events = f.events) => {
    const monitor = createHealthMonitor({ store, events, logger: f.logger, clock: f.clock, probe: (target: HealthTarget) => {
      const key = `${target.kind}:${target.id}`; probes.push({ at: f.clock.now().getTime(), key });
      return Promise.resolve(results.get(key) ?? up);
    } });
    monitor.start(); return monitor;
  };
  const off = f.events.subscribe((event) => { sent.push(event); });
  const types = () => sent.map((event) => event.type);
  return { ...f, store, results, probes, sent, types, proxy, stream, start, cleanup() { off(); f.cleanup(); } };
}

test("targets come only from enabled hosts with the check on, with the right address, host name and TCP", () => {
  const f = monitorFixture();
  try {
    f.proxy(1, { health_check_path: "/healthz?a=1" }); f.proxy(2, { enabled: 0 }); f.proxy(3, { health_check: 0 });
    f.proxy(4, { domain_names: '["*.wild.test"]', forward_scheme: "https", forward_host: "2001:db8::1", forward_port: 8443 });
    f.stream(1); f.stream(2, { incoming_port: 53, tcp_forwarding: 0, udp_forwarding: 1 });
    expect(f.store.targets()).toEqual([
      { kind: "proxy", id: 1, name: "*.site1.test", scheme: "http", address: "app1", port: 3000, path: "/healthz?a=1", hostHeader: "site1.test", serverName: "app1" },
      { kind: "proxy", id: 4, name: "*.wild.test", scheme: "https", address: "2001:db8::1", port: 8443, path: "/", hostHeader: null, serverName: null },
      { kind: "stream", id: 1, name: "3306", address: "::1", port: 3307 },
    ]);
  } finally { f.cleanup(); }
});

test("three failures in a row report one outage; two good answers report one recovery with the outage time", async () => {
  const f = monitorFixture(); f.proxy(1, { health_check_path: "/ready?key=private" }); f.results.set("proxy:1", up);
  const monitor = f.start();
  try {
    await f.clock.advance(3 * MINUTE);
    expect(monitor.status()).toEqual([{ kind: "proxy", id: 1, state: "up", since: "2026-10-30T00:00:00.000Z", checkedAt: "2026-10-30T00:03:00.000Z", error: null, httpStatus: 200 }]);
    f.results.set("proxy:1", down); await f.clock.advance(MINUTE + 10 * SECOND);
    expect(f.types()).toEqual([]); expect(monitor.status()[0]).toMatchObject({ state: "up", error: "refused" });
    await f.clock.advance(10 * SECOND);
    expect(f.sent).toMatchObject([{ type: "host_down", severity: "critical", data: { kind: "proxy", hostId: 1, name: "*.site1.test", target: "http://app1:3000/ready", error: "refused", failures: 3, since: "2026-10-30T00:04:00.000Z" } }]);
    expect(monitor.status()[0]).toMatchObject({ state: "down", since: "2026-10-30T00:04:00.000Z" });
    await f.clock.advance(20 * MINUTE); expect(f.types()).toEqual(["host_down"]);
    f.results.set("proxy:1", up); await f.clock.advance(MINUTE); expect(f.types()).toEqual(["host_down"]);
    await f.clock.advance(10 * SECOND);
    expect(f.types()).toEqual(["host_down", "host_recovered"]);
    expect(f.sent[1]).toMatchObject({ severity: "low", data: { downSeconds: 21 * 60 + 20, since: "2026-10-30T00:04:00.000Z", recoveredAt: "2026-10-30T00:25:20.000Z" } });
    expect(monitor.status()[0]).toMatchObject({ state: "up", since: "2026-10-30T00:25:20.000Z", error: null });
    await f.clock.advance(10 * MINUTE); expect(f.sent).toHaveLength(2);
  } finally { await monitor.stop(); f.cleanup(); }
});

test("a short interruption reports nothing", async () => {
  const f = monitorFixture(); f.stream(1);
  const monitor = f.start();
  try {
    await f.clock.advance(3 * MINUTE);
    f.results.set("stream:1", down); await f.clock.advance(MINUTE + 10 * SECOND);
    f.results.set("stream:1", up); await f.clock.advance(10 * MINUTE);
    expect(f.sent).toEqual([]); expect(monitor.status()[0]).toMatchObject({ kind: "stream", state: "up" });
  } finally { await monitor.stop(); f.cleanup(); }
});

test("a second outage on the same day is reported again", async () => {
  const f = monitorFixture(); f.proxy(1);
  const channel = f.channels.create({ ...telegramInput, threshold: "critical" });
  const routing = f.events.subscribe(createRouting({ channels: f.channels, outbox: f.outbox, now: f.clock.now, settings: () => f.settings.read().notifications, renderOptions: () => ({}) }));
  const monitor = f.start();
  try {
    await f.clock.advance(3 * MINUTE);
    for (let round = 0; round < 2; round++) {
      f.results.set("proxy:1", down); await f.clock.advance(3 * MINUTE); f.results.set("proxy:1", up); await f.clock.advance(3 * MINUTE);
    }
    expect(f.types()).toEqual(["host_down", "host_recovered", "host_down", "host_recovered"]);
    expect(f.outbox.list({ channelId: channel.id, page: 1, perPage: 50 }).total).toBe(4);
  } finally { await monitor.stop(); routing(); f.cleanup(); }
});

test("nothing is reported while applications start together with Menshen, then a real outage is", async () => {
  const f = monitorFixture(); f.proxy(1); f.proxy(2); f.results.set("proxy:1", down).set("proxy:2", down);
  const monitor = f.start();
  try {
    await f.clock.advance(STARTUP_GRACE_MS - 15 * SECOND); expect(f.sent).toEqual([]); expect(monitor.status()[0]).toMatchObject({ state: "pending", error: "refused" });
    f.results.set("proxy:1", up); await f.clock.advance(30 * SECOND);
    expect(f.sent).toMatchObject([{ type: "host_down", data: { hostId: 2, since: "2026-10-30T00:00:00.250Z" } }]);
    expect(monitor.status().map((item) => item.state)).toEqual(["up", "down"]);
  } finally { await monitor.stop(); f.cleanup(); }
});

test("a restart neither repeats a known outage nor loses its recovery", async () => {
  const f = monitorFixture(); f.proxy(1); f.store.save({ kind: "proxy", id: 1 }, { state: "down", since: "2026-10-29T23:00:00.000Z" }); f.results.set("proxy:1", down);
  const monitor = f.start();
  try {
    expect(monitor.status()[0]).toMatchObject({ state: "down", since: "2026-10-29T23:00:00.000Z" });
    await f.clock.advance(10 * MINUTE); expect(f.sent).toEqual([]);
    f.results.set("proxy:1", up); await f.clock.advance(2 * MINUTE);
    expect(f.sent).toMatchObject([{ type: "host_recovered", data: { downSeconds: 71 * 60 } }]);
    expect(f.store.states().get("proxy:1")).toEqual({ state: "up", since: "2026-10-30T00:11:00.000Z" });
  } finally { await monitor.stop(); f.cleanup(); }
});

test("an unstable service stops filling the channel after three outages in an hour", async () => {
  const f = monitorFixture(); f.proxy(1);
  const monitor = f.start(), outage = async () => { f.results.set("proxy:1", down); await f.clock.advance(2 * MINUTE); f.results.set("proxy:1", up); await f.clock.advance(2 * MINUTE); };
  try {
    await f.clock.advance(3 * MINUTE);
    for (let round = 0; round < 10; round++) await outage();
    expect(f.types()).toEqual(["host_down", "host_recovered", "host_down", "host_recovered", "host_down"]);
    await f.clock.advance(12 * MINUTE); expect(f.types().slice(5)).toEqual(["host_recovered"]);
  } finally { await monitor.stop(); f.cleanup(); }
});

test("an edited target is checked at once and its recovery is reported; a removed one is forgotten without a message", async () => {
  const f = monitorFixture(); f.proxy(1); f.stream(1); f.results.set("proxy:1", down).set("stream:1", down);
  const monitor = f.start();
  try {
    await f.clock.advance(3 * MINUTE); expect(f.types()).toEqual(["host_down", "host_down"]);
    f.db.execute("UPDATE proxy_hosts SET forward_port = 3001 WHERE id = 1"); f.db.execute("UPDATE streams SET enabled = 0 WHERE id = 1");
    f.results.set("proxy:1", up); f.probes.length = 0; monitor.sync(); await f.clock.advance(0);
    expect(f.probes.map((item) => item.key)).toEqual(["proxy:1"]); expect(monitor.status()).toHaveLength(1);
    await f.clock.advance(10 * SECOND);
    expect(f.types().slice(2)).toEqual(["host_recovered"]); expect(f.sent[2]!.data).toMatchObject({ target: "http://app1:3001/" });
    expect([...f.store.states().keys()]).toEqual(["proxy:1"]);
    monitor.sync(); f.probes.length = 0; await f.clock.advance(5 * SECOND); expect(f.probes).toEqual([]);
  } finally { await monitor.stop(); f.cleanup(); }
});

test("a result for an address that changed meanwhile is ignored", async () => {
  const f = monitorFixture(); f.proxy(1);
  const pending: ((result: HealthResult) => void)[] = [];
  const monitor = createHealthMonitor({ store: f.store, events: f.events, logger: f.logger, clock: f.clock, probe: () => new Promise((resolve) => { pending.push(resolve); }) });
  try {
    monitor.start(); await f.clock.advance(0); expect(pending).toHaveLength(1);
    f.db.execute("UPDATE proxy_hosts SET forward_host = 'other' WHERE id = 1"); monitor.sync(); await f.clock.advance(0); expect(pending).toHaveLength(2);
    pending[0]!(down); await settle(); expect(monitor.status()[0]).toMatchObject({ state: "pending", checkedAt: null });
    pending[1]!(up); await settle(); expect(monitor.status()[0]).toMatchObject({ state: "up" });
  } finally { await monitor.stop(); f.cleanup(); }
});

test("checks go on when an event cannot be stored and stop when Menshen stops", async () => {
  const f = monitorFixture(); f.proxy(1); f.results.set("proxy:1", down);
  const monitor = f.start({ ...f.events, emit() { throw new Error("full"); } });
  try {
    await f.clock.advance(5 * MINUTE); expect(monitor.status()[0]).toMatchObject({ state: "down" });
    await monitor.stop(); f.probes.length = 0; monitor.sync(); await f.clock.advance(5 * MINUTE); expect(f.probes).toEqual([]);
  } finally { await monitor.stop(); f.cleanup(); }
});

test("an outage passes quiet hours and reaches the critical recipients, and so does its recovery; both can be switched off", () => {
  const f = monitorFixture(), quiet = { quietFrom: 0, quietTo: 1439, threshold: "critical" as const };
  try {
    const on = f.channels.create({ ...emailInput, ...quiet }), silent = f.channels.create({ ...telegramInput, ...quiet, routing: { ...telegramInput.routing, host_down: "off", host_recovered: "off" } });
    const route = createRouting({ channels: f.channels, outbox: f.outbox, now: f.clock.now, settings: () => f.settings.read().notifications, renderOptions: () => ({ publicUrl: "https://admin.test" }), zone: "UTC" });
    const data = { kind: "stream", hostId: 2, name: "3306", target: "10.0.0.6:3306" };
    route(f.emit({ type: "host_down", severity: "critical", subject: "a", data: { ...data, error: "timeout", httpStatus: null, failures: 3 } }), true);
    route(f.emit({ type: "host_recovered", severity: "low", subject: "a", data: { ...data, downSeconds: 754 } }), true);
    route(f.emit({ type: "source_recovered", severity: "low", subject: "a", data: { source: "x" } }), true);
    const rows = f.outbox.list({ channelId: on.id, page: 1, perPage: 50 }).items.sort((a, b) => a.id - b.id);
    expect(rows).toHaveLength(2); expect(rows.every((item) => item.nextAttemptAt === f.clock.now().toISOString())).toBe(true);
    const messages = rows.map((item) => MessagePayloadSchema.parse(JSON.parse(f.outbox.stored(item.id).payload)));
    expect(messages.map((item) => item.severity)).toEqual(["critical", "critical"]);
    expect(messages[0]!.rendered.text).toBe("服務異常 (嚴重)\n串流連接埠 3306 沒有正常回應\n連續 3 次檢查失敗：10 秒內沒有回應。\n檢查對象：10.0.0.6:3306\n在 npc 開啟: https://admin.test/hosts/streams");
    expect(messages[1]!.rendered.subject).toBe("[npc] 低 串流連接埠 3306 已恢復"); expect(messages[1]!.rendered.text).toContain("中斷時間：12 分鐘。");
    expect(f.outbox.list({ channelId: silent.id, page: 1, perPage: 50 }).total).toBe(0);
  } finally { f.cleanup(); }
});
