import { expect, test } from "bun:test";
import { join } from "node:path";
import { LiveSnapshotSchema, LiveTickSchema } from "@npc/shared";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { migrateCore } from "../main";
import type { SocketFetch } from "../metrics/sampler";
import { METRICS_SOCKET } from "../nginx/render/metrics";
import { createLiveFeed } from "./feed";
import type { LiveMessage } from "./feed";
import { Clock, flush, NOW } from "./testing";

const event = (id: number, host = "0") => [id, NOW / 1000, "8.8.8.8", "TW", host, "GET", "/path?q=1", 403];
const reading = (seq = 0, requests = seq, events: unknown[] = [], stopped = seq) => ({ seq, countries: { TW: [requests, stopped] }, events });
function fixture() {
  const layout = createTestLayout(), db = openDatabase(join(layout.config.dataDir, "live.sqlite"), layout.files); migrateCore(db);
  const clock = new Clock(), warnings: string[] = [], calls: { url: string; unix: string; signal: AbortSignal }[] = [];
  let response: unknown = reading(), custom: SocketFetch | undefined, geoip = true, queries = 0;
  const feed = createLiveFeed({ db: { ...db, query<T extends object>(sql: string) { queries++; return db.query<T>(sql); } }, clock,
    fetch: (url, options) => { calls.push({ url, unix: options.unix, signal: options.signal }); return custom ? custom(url, options) : Promise.resolve(Response.json(response)); },
    logger: createLogger("live-test", line => { warnings.push(line); }), geoip: () => geoip });
  return { db, clock, warnings, calls, feed, queries: () => queries,
    response(value: unknown) { response = value; }, fetch(value: SocketFetch | undefined) { custom = value; }, geoip(value: boolean) { geoip = value; },
    close() { feed.stop(); db.close(); layout.cleanup(); } };
}
function collect(feed: ReturnType<typeof createLiveFeed>, messages: LiveMessage[]) {
  return feed.subscribe(message => {
    (message.event === "snapshot" ? LiveSnapshotSchema : LiveTickSchema).parse(message.data);
    messages.push(message);
  });
}

test("no idle reads; first subscribe starts one shared timer, fresh snapshot for each viewer, last unsubscribe forgets baseline", async () => {
  const f = fixture(), first: LiveMessage[] = [], second: LiveMessage[] = [];
  try {
    await f.clock.advance(5000); expect(f.calls).toHaveLength(0); expect(f.clock.pending.size).toBe(0);
    f.response(reading(2, 10, [event(1), event(2)])); const off = collect(f.feed, first); await flush();
    expect(first[0]?.event).toBe("snapshot"); expect(f.clock.pending.size).toBe(1);
    expect(f.calls[0]).toMatchObject({ url: "http://localhost/live", unix: METRICS_SOCKET });
    f.response(reading(3, 15, [event(3)])); await f.clock.advance(1000);
    expect(first[1]).toMatchObject({ event: "tick", data: { countries: [{ country: "TW", requests: 5, stopped: 1 }], dropped: 0 } });
    expect(f.calls[1]?.url).toBe("http://localhost/live?after=2");
    f.response(reading(3, 15, [event(1), event(2), event(3)])); const off2 = collect(f.feed, second); await flush();
    expect(second[0]?.event).toBe("snapshot"); expect(second[0]?.data.events).toHaveLength(3);
    expect(first[2]).toMatchObject({ event: "tick", data: { countries: [], events: [] } });
    expect(f.clock.pending.size).toBe(1); off(); await f.clock.advance(1000);
    expect(second[1]?.event).toBe("tick"); off2(); expect(f.clock.pending.size).toBe(0);
    const calls = f.calls.length; await f.clock.advance(5000); expect(f.calls).toHaveLength(calls);
    const off3 = collect(f.feed, first); await flush(); expect(first.at(-1)?.event).toBe("snapshot"); off3();
  } finally { f.close(); }
});

test("country totals sorted, nonzero deltas, lower sequence, either lower counter and missing counters reset everyone", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    f.response({ seq: 10, countries: { TW: [20, 10], US: [40, 2] }, events: [] }); collect(f.feed, messages); await flush();
    expect(messages[0]?.data.countries.map(cc => cc.country)).toEqual(["US", "TW"]);
    f.response({ seq: 11, countries: { TW: [23, 11], US: [40, 2] }, events: [] }); await f.clock.advance(1000);
    expect(messages.at(-1)).toMatchObject({ event: "tick", data: { countries: [{ country: "TW", requests: 3, stopped: 1 }], dropped: 1 } });
    for (const next of [reading(1, 30, [], 12), reading(2, 29, [], 13), reading(3, 31, [], 12), { seq: 4, countries: {}, events: [] }]) {
      f.response(next); await f.clock.advance(1000); expect(messages.at(-1)?.event).toBe("snapshot");
    }
  } finally { f.close(); }
});

test("ring overrun, internal sequence gaps, invalid events and newest 100 cap all count toward dropped", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    f.response(reading(5, 5, Array.from({ length: 5 }, (_, i) => event(i + 1)))); collect(f.feed, messages); await flush();
    f.response(reading(405, 405, Array.from({ length: 256 }, (_, i) => event(i + 150)))); await f.clock.advance(1000);
    expect(messages.at(-1)).toMatchObject({ event: "tick", data: { dropped: 300 } });
    expect(messages.at(-1)?.data.events.map(e => e.id)).toEqual(Array.from({ length: 100 }, (_, i) => i + 306));
    f.response(reading(410, 410, [event(406), [407], event(409)])); await f.clock.advance(1000);
    expect(messages.at(-1)).toMatchObject({ event: "tick", data: { dropped: 3 } });
    f.response(reading(1, 1, [event(1)])); await f.clock.advance(1000);
    f.response(reading(201, 201, Array.from({ length: 200 }, (_, i) => event(i + 2))));
    const newcomer: LiveMessage[] = []; collect(f.feed, newcomer); await flush();
    expect(newcomer[0]?.data.events).toHaveLength(100); expect(newcomer[0]?.data.events[0]?.id).toBe(102);
  } finally { f.close(); }
});

test("untrusted events are dropped; unknown countries become ZZ, controls replaced, paths truncated, times ISO", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    const bad = (id: number, index: number, value: unknown) => { const e = event(id); e.splice(index, 1, value as string); return e; };
    const long = event(1); long[3] = "XX"; long[6] = "/a\n\r\t\u007f\u0085" + "x".repeat(600);
    f.response({ seq: 12, countries: { TW: [3, 1], XX: [4, 2], tw: [5, 3] }, events: [long,
      bad(2, 2, "8.8.8.8\n"), bad(3, 5, "get"), bad(4, 5, "X".repeat(21)), bad(5, 7, 99), bad(6, 7, 1000),
      bad(7, 4, "proxy:0"), bad(8, 1, -1), bad(9, 4, "proxy:9999999999999999"), bad(10, 0, 13), bad(11, 5, "GET\n"), event(12)] });
    collect(f.feed, messages); await flush();
    const snapshot = messages[0]!.data; expect(snapshot.events).toHaveLength(2);
    expect(snapshot.events[0]).toMatchObject({ country: "ZZ", at: new Date(NOW).toISOString(), path: "/a" + "\uFFFD".repeat(5) + "x".repeat(505) });
    expect(snapshot.countries).toEqual([{ country: "ZZ", requests: 9, stopped: 5 }, { country: "TW", requests: 3, stopped: 1 }]);
  } finally { f.close(); }
});

test("unavailable snapshots/ticks, one warning per outage, recovery snapshot and geoip state", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    f.response({ seq: -1 }); f.geoip(false); collect(f.feed, messages); await flush();
    expect(messages[0]).toMatchObject({ event: "snapshot", data: { available: false, geoip: false, countries: [], events: [] } });
    await f.clock.advance(1000); expect(f.warnings).toHaveLength(1);
    expect(messages[1]).toMatchObject({ event: "tick", data: { available: false, countries: [], events: [], dropped: 0 } });
    f.response(reading(4)); f.geoip(true); await f.clock.advance(1000);
    expect(messages[2]).toMatchObject({ event: "snapshot", data: { available: true, geoip: true } });
    f.fetch(() => Promise.reject(new Error("socket unavailable"))); await f.clock.advance(1000); await f.clock.advance(1000);
    expect(f.warnings).toHaveLength(2);
  } finally { f.close(); }
});

test("800ms deadline, chunked and declared 1MiB body cap, cancellation and resubscription isolate stale reads", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    let resolve: ((response: Response) => void) | undefined;
    f.fetch(() => new Promise<Response>(done => { resolve = done; })); const off = collect(f.feed, messages);
    await f.clock.advance(799); expect(messages).toHaveLength(0);
    await f.clock.advance(1); expect(messages[0]?.data.available).toBe(false); expect(f.calls[0]?.signal.aborted).toBe(true);
    off(); f.fetch(undefined); collect(f.feed, messages); await flush(); expect(messages[1]?.event).toBe("snapshot");
    resolve?.(Response.json(reading(99))); await flush(); expect(messages).toHaveLength(2);
    for (const declared of [true, false]) {
      f.fetch(() => Promise.resolve(new Response(new Uint8Array(1024 * 1024 + 1), { headers: declared ? { "Content-Length": "1048577" } : {} })));
      await f.clock.advance(1000); expect(messages.at(-1)?.data.available).toBe(false);
    }
    expect(f.warnings).toHaveLength(2);
  } finally { f.close(); }
});

test("all host kinds, deleted host and default resolve with at most one DB read per sample", async () => {
  const f = fixture(), messages: LiveMessage[] = [];
  try {
    const at = new Date(NOW).toISOString();
    f.db.execute("INSERT INTO proxy_hosts (id, domain_names, forward_scheme, forward_host, forward_port, owner_user_id, created_at, updated_at) VALUES (1, ?, 'http', '127.0.0.1', 80, 1, ?, ?)", ['["proxy.test","second.test"]', at, at]);
    f.db.execute("INSERT INTO redirection_hosts (id, domain_names, forward_scheme, forward_domain_name, forward_http_code, owner_user_id, created_at, updated_at) VALUES (1, ?, 'https', 'example.test', 301, 1, ?, ?)", ['["redirect.test"]', at, at]);
    f.db.execute("INSERT INTO dead_hosts (id, domain_names, owner_user_id, created_at, updated_at) VALUES (1, ?, 1, ?, ?)", ['["dead.test"]', at, at]);
    f.response(reading(6, 6, [event(1, "proxy:1"), event(2, "redirection:1"), event(3, "dead:1"), event(4, "dead:2"), event(5), event(6, "proxy:1")]));
    collect(f.feed, messages); await flush();
    expect(messages[0]?.data.events.map(({ hostKind, hostId, hostName }) => [hostKind, hostId, hostName])).toEqual([
      ["proxy", 1, "proxy.test"], ["redirection", 1, "redirect.test"], ["dead", 1, "dead.test"], ["dead", 2, null], [null, null, null], ["proxy", 1, "proxy.test"],
    ]); expect(f.queries()).toBe(1);
    f.db.execute("DELETE FROM proxy_hosts WHERE id = 1");
    f.response(reading(7, 7, [event(7, "proxy:1")])); await f.clock.advance(1000);
    expect(messages.at(-1)?.data.events[0]).toMatchObject({ hostKind: "proxy", hostId: 1, hostName: null }); expect(f.queries()).toBe(2);
  } finally { f.close(); }
});

test("a viewer joining an in-flight read gets a fresh read; resets reach every viewer, including masked unknown-country resets", async () => {
  const f = fixture(), first: LiveMessage[] = [], second: LiveMessage[] = [];
  try {
    let resolve: ((response: Response) => void) | undefined;
    f.fetch(() => new Promise<Response>(done => { resolve = done; }));
    collect(f.feed, first); collect(f.feed, second); expect(f.calls).toHaveLength(1);
    f.fetch(undefined); f.response({ seq: 1, countries: { XX: [10, 1], ZZ: [5, 0] }, events: [] });
    resolve?.(Response.json(reading(1))); await flush();
    expect(first[0]?.event).toBe("snapshot"); expect(second).toHaveLength(0);
    await f.clock.advance(0); expect(f.calls).toHaveLength(2); expect(second[0]?.event).toBe("snapshot");
    f.response({ seq: 2, countries: { XX: [9, 1], ZZ: [10, 0] }, events: [] }); await f.clock.advance(1000);
    expect(first.at(-1)?.event).toBe("snapshot"); expect(second.at(-1)?.event).toBe("snapshot");
    f.response(reading()); await f.clock.advance(1000);
    expect(first.at(-1)?.event).toBe("snapshot"); expect(second.at(-1)?.event).toBe("snapshot");
  } finally { f.close(); }
});
