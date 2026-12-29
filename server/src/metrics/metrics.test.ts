import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFileSystem } from "../adapters/fs";
import { removeStaleMetricsSocket } from "./index";
import { MetricsQuerySchema, MetricsResponseSchema } from "@npc/shared";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { createTestLayout } from "../testing/fixtures";
import { migrateCore } from "../main";
import { wiredFixture, proxyInput } from "../hosts/testing";
import { createMetricsStore, DAY, HOUR, MINUTE, p95, zero } from "./store";
import type { Counts } from "./store";
import { counterDeltas, createMetricsSampler, parseCounters } from "./sampler";
import type { MetricsClock, MetricsTimer, SocketFetch } from "./sampler";
import { METRICS_SOCKET } from "../nginx/render/metrics";

const now = Date.parse("2026-11-02T12:00:00Z");
const counts = (n: number): Counts => ({ ...zero(), requests: n, s2xx: n, bytes: n * 100, b0: n });
const one = (n: number) => new Map([["proxy:1", counts(n)]]);
function fixture() {
  const layout = createTestLayout(), db = openDatabase(join(layout.config.dataDir, "metrics.sqlite"), layout.files);
  migrateCore(db);
  return { db, store: createMetricsStore(db), close() { db.close(); layout.cleanup(); } };
}
class Clock implements MetricsClock {
  time = now + 1234;
  pending = new Map<MetricsTimer, { at: number; callback: () => void }>();
  unrefs = 0;
  now = () => this.time;
  setTimeout(callback: () => void, ms: number): MetricsTimer {
    const timer = { unref: () => { this.unrefs++; } }; this.pending.set(timer, { at: this.time + ms, callback }); return timer;
  }
  clearTimeout(timer: MetricsTimer): void { this.pending.delete(timer); }
  async advance(ms: number) {
    const until = this.time + ms;
    for (;;) {
      const next = [...this.pending].sort((a, b) => a[1].at - b[1].at)[0];
      if (!next || next[1].at > until) break;
      this.time = next[1].at; this.pending.delete(next[0]); next[1].callback();
      for (let i = 0; i < 20; i++) await Promise.resolve();
    }
    this.time = until;
  }
}

test("counter schema, noncumulative bucket p95 and per-counter reset deltas", () => {
  expect(parseCounters({ "proxy:1:requests": 10, "dead:1:requests": 5 }).size).toBe(2);
  for (const invalid of [{ "proxy:1:unknown": 1 }, { "__proto__:requests": 1 }, { "proxy:1:requests": -1 }]) expect(() => parseCounters(invalid)).toThrow();
  expect(counterDeltas(one(12), one(10)).get("proxy:1")).toEqual(counts(2));
  expect(counterDeltas(one(3), one(10)).get("proxy:1")).toEqual(counts(3));
  expect(counterDeltas(one(7), new Map()).get("proxy:1")).toEqual(counts(7));
  expect(p95(zero())).toEqual({ p95Ms: null, p95Overflow: false });
  expect(p95({ ...zero(), b0: 94, b3: 1, b7: 5 })).toEqual({ p95Ms: 500, p95Overflow: false });
  expect(p95({ ...zero(), b0: 94, b7: 6 })).toEqual({ p95Ms: 5000, p95Overflow: true });
});

test("one unref timer aligns reads, baselines, stores minute deltas, and handles reset", async () => {
  const f = fixture(), clock = new Clock(), calls: { unix: string; url: string }[] = [];
  const snapshots = [10, 17, 2];
  const fetch: SocketFetch = (url, options) => { calls.push({ unix: options.unix, url }); return Promise.resolve(Response.json({ "proxy:1:requests": snapshots.shift(), "proxy:1:b0": calls.length })); };
  const sampler = createMetricsSampler({ store: f.store, clock, fetch, logger: createLogger("test", () => {}) });
  try {
    sampler.start(); sampler.start(); expect(clock.pending.size).toBe(1);
    await clock.advance(MINUTE - 1235); expect(calls).toHaveLength(0);
    await clock.advance(1); expect(calls).toEqual([{ unix: METRICS_SOCKET, url: "http://localhost/counters" }]);
    expect(f.db.query("SELECT * FROM metrics_minute")).toHaveLength(0);
    await clock.advance(MINUTE); await clock.advance(MINUTE);
    expect(f.db.query("SELECT bucket, requests FROM metrics_minute WHERE host_id = 'proxy:1' ORDER BY bucket")).toEqual([
      { bucket: now + MINUTE, requests: 7 }, { bucket: now + 2 * MINUTE, requests: 2 },
    ]);
    expect(clock.pending.size).toBe(1); expect(clock.unrefs).toBeGreaterThan(3);
    await sampler.stop(); expect(clock.pending.size).toBe(0);
    await clock.advance(MINUTE * 10); expect(calls).toHaveLength(3);
  } finally { await sampler.stop(); f.close(); }
});

test("outages log once, recover without losing deltas, and shutdown aborts a hung fetch without a late DB write", async () => {
  const f = fixture(), clock = new Clock(), logs: string[] = [];
  let mode: "ok" | "fail" | "hang" = "ok", count = 10, signal: AbortSignal | undefined;
  const fetch: SocketFetch = (_url, options) => {
    signal = options.signal;
    if (mode === "fail") return Promise.reject(new Error("private diagnostic"));
    if (mode === "hang") return new Promise(() => {});
    return Promise.resolve(Response.json({ "proxy:1:requests": count }));
  };
  const sampler = createMetricsSampler({ store: f.store, clock, fetch, logger: createLogger("test", line => logs.push(line)) });
  try {
    sampler.start(); await clock.advance(MINUTE); mode = "fail";
    await clock.advance(2 * MINUTE); expect(logs).toHaveLength(1); expect(logs.join()).not.toContain("private diagnostic");
    mode = "ok"; count = 30; await clock.advance(MINUTE);
    expect(f.db.query<{ requests: number }>("SELECT requests FROM metrics_minute WHERE host_id = 'proxy:1'")[0]?.requests).toBe(20);
    mode = "hang"; await clock.advance(MINUTE); expect(clock.pending.size).toBe(1);
    await clock.advance(1500); expect(signal?.aborted).toBe(true); expect(logs).toHaveLength(2);
    await clock.advance(MINUTE - 1500);
    const start = performance.now(); await sampler.stop(); expect(performance.now() - start).toBeLessThan(2000);
    expect(signal?.aborted).toBe(true); expect(clock.pending.size).toBe(0);
    expect(f.db.query("SELECT * FROM metrics_minute WHERE host_id = 'proxy:1'")).toHaveLength(1);
  } finally { await sampler.stop(); f.close(); }
});

test("rollup adds partial hours exactly once and retention removes old hours", () => {
  const f = fixture();
  try {
    const old = now - 2 * DAY - HOUR;
    f.store.write(old, one(4), old + MINUTE);
    f.store.write(old + MINUTE, one(6), old + 2 * MINUTE);
    f.store.write(now - 31 * DAY, one(100), now - 31 * DAY + MINUTE);
    f.store.write(now - MINUTE, one(9), now);
    f.store.retain(now); f.store.retain(now);
    expect(f.db.query("SELECT bucket, requests, b0, samples FROM metrics_hour")).toEqual([{ bucket: old, requests: 10, b0: 10, samples: 2 }]);
    expect(f.db.query("SELECT bucket, requests FROM metrics_minute")).toEqual([{ bucket: now - MINUTE, requests: 9 }]);
    f.store.write(old + 2 * MINUTE, one(3), now);
    expect(f.db.query("SELECT requests, samples FROM metrics_hour")).toEqual([{ requests: 13, samples: 3 }]);
    const response = f.store.read({ range: "7d" }, now);
    expect(response.points.reduce((sum, point) => sum + point.requests, 0)).toBe(22);
    expect(response.summaries.find(host => host.hostId === "proxy:1")?.requests).toBe(22);
  } finally { f.close(); }
});

test("ranges have bounded aligned points, combine buckets before p95, and never mix host kinds", () => {
  const f = fixture();
  try {
    f.store.write(now - 2 * MINUTE, new Map([["proxy:1", { ...counts(100), b0: 94, b2: 6 }], ["dead:1", { ...zero(), requests: 20, s4xx: 20, b7: 20, stopped: 15 }]]), now);
    f.store.write(now - MINUTE, one(100), now);
    for (const [range, length, step] of [["1h", 60, 60], ["24h", 288, 300], ["7d", 168, 3600], ["30d", 720, 3600]] as const) {
      const response = MetricsResponseSchema.parse(f.store.read({ range }, now));
      expect(response.points).toHaveLength(length); expect(response.stepSeconds).toBe(step);
      expect(response.points.reduce((sum, point) => sum + point.requests, 0)).toBe(220);
      expect(response.summaries.find(row => row.hostId === "dead:1")?.stopped).toBe(15);
      expect(response.approximateP95).toBe(true);
    }
    const filtered = f.store.read({ range: "24h", hostId: "proxy:1" }, now);
    expect(filtered.summaries).toHaveLength(1); expect(filtered.points.at(-1)?.p95Ms).toBe(50);
    expect(filtered.points.at(-1)?.requests).toBe(200); expect(filtered.points[0]?.samples).toBe(0);
    expect(filtered.hosts.some(host => host.hostId === "dead:1")).toBe(true);
    for (const query of [{ range: "12h" }, { hostId: "1" }, { range: "1h", extra: "no" }]) expect(MetricsQuerySchema.safeParse(query).success).toBe(false);
  } finally { f.close(); }
});

test("wired metrics API admits viewers, rejects anonymous/invalid queries and returns host display names", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    expect((await f.raw("/metrics")).status).toBe(401);
    expect((await admin.request("/users", "POST", { email: "viewer@example.test", name: "Viewer", password: "viewer-password-123", role: "viewer" })).status).toBe(201);
    expect((await admin.request("/proxy-hosts", "POST", proxyInput)).status).toBe(201);
    const viewer = await f.identity("viewer@example.test", "viewer-password-123");
    const store = createMetricsStore(f.db), stamp = Date.parse("2026-10-30T12:00:00Z");
    store.write(stamp - MINUTE, new Map([["proxy:1", { ...counts(20), s2xx: 18, s5xx: 2, stopped: 1 }]]), stamp);
    for (const range of ["1h", "24h", "7d", "30d"]) {
      const response = await viewer.request(`/metrics?range=${range}&hostId=proxy%3A1`);
      expect(response.status).toBe(200); expect(response.headers.get("Cache-Control")).toBe("no-store");
      const payload = MetricsResponseSchema.parse(await response.json());
      expect(payload.summaries[0]).toMatchObject({ displayName: "example.test", requests: 20, s5xxRatio: 0.1, stopped: 1 });
    }
    for (const query of ["range=no", "hostId=1", "range=1h&range=24h", "other=x"]) expect((await viewer.request(`/metrics?${query}`)).status).toBe(400);
    expect((await viewer.request("/metrics", "POST")).status).toBe(404);
  } finally { f.cleanup(); }
});

test("a stale metrics socket file is removed before nginx starts; nothing to do when absent", () => {
  const dir = mkdtempSync(join(tmpdir(), "npc-metrics-socket-"));
  try {
    const files = createFileSystem({ writable: [dir], readOnlyFiles: [] });
    const path = join(dir, "nginx-metrics.sock"), lines: string[] = [];
    const logger = createLogger("test", (line) => lines.push(line));
    removeStaleMetricsSocket(files, logger, path);
    expect(lines).toHaveLength(0);
    files.writeText(path, "", true);
    removeStaleMetricsSocket(files, logger, path);
    expect(files.exists(path)).toBe(false);
    expect(lines.join("\n")).toContain("stale nginx metrics socket");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
