import { DomainNames, IpAddress, LIVE_EVENTS_MAX, LiveCountryCode, LiveEventSchema,
  LiveSnapshotSchema, LiveTickSchema, MetricsHostIdSchema, z } from "@npc/shared";
import type { LiveCountry, LiveEvent, LiveSnapshot, LiveTick } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import type { MetricsClock, MetricsTimer, SocketFetch } from "../metrics/sampler";
import { METRICS_SOCKET } from "../nginx/render/metrics";

export const liveClock: MetricsClock = {
  now: Date.now, setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: timer => clearTimeout(timer as ReturnType<typeof setTimeout>),
};
export type LiveMessage = { event: "snapshot"; data: LiveSnapshot } | { event: "tick"; data: LiveTick };
const count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const RawSnapshot = z.strictObject({
  seq: count,
  countries: z.record(z.string().max(64), z.tuple([count, count])).refine(value => Object.keys(value).length <= 1000),
  events: z.array(z.unknown()).max(256),
});
const RawEvent = z.tuple([
  count.refine(id => id > 0), z.number().finite().min(0).max(253402300799.999), IpAddress,
  z.unknown(), MetricsHostIdSchema, z.string().regex(/^[A-Z_-]{1,20}(?![\s\S])/), z.string(), z.number().int().min(100).max(999),
]);
const country = (value: unknown) => LiveCountryCode.safeParse(value).data ?? "ZZ";
type Reading = { seq: number; countries: Map<string, LiveCountry>; counters: Map<string, [number, number]>; events: LiveEvent[] };

function hostNames(db: DatabaseConnection): Map<string, string> {
  const names = new Map<string, string>();
  const rows = db.query<{ kind: string; id: number; domain_names: string }>(`SELECT 'proxy' AS kind, id, domain_names FROM proxy_hosts
    UNION ALL SELECT 'redirection' AS kind, id, domain_names FROM redirection_hosts
    UNION ALL SELECT 'dead' AS kind, id, domain_names FROM dead_hosts`);
  for (const row of rows) {
    const key = MetricsHostIdSchema.parse(`${row.kind}:${row.id}`);
    const domains = DomainNames.parse(JSON.parse(row.domain_names) as unknown);
    names.set(key, domains[0]!);
  }
  return names;
}
function parseReading(value: unknown, db: DatabaseConnection): Reading {
  const raw = RawSnapshot.parse(value), countries = new Map<string, LiveCountry>();
  for (const [code, [requests, stopped]] of Object.entries(raw.countries)) {
    const cc = country(code), before = countries.get(cc);
    countries.set(cc, { country: cc, requests: count.parse(requests + (before?.requests ?? 0)), stopped: count.parse(stopped + (before?.stopped ?? 0)) });
  }
  let names: Map<string, string> | undefined;
  const events = new Map<number, LiveEvent>();
  for (const value of raw.events) {
    const parsed = RawEvent.safeParse(value);
    if (!parsed.success) continue;
    const [id, seconds, sourceIp, cc, host, method, uri, status] = parsed.data;
    if (id > raw.seq) continue;
    const [kind, number] = host.split(":"), hostId = host === "0" ? null : Number(number);
    if (hostId !== null && !Number.isSafeInteger(hostId)) continue;
    if (host !== "0") names ??= hostNames(db);
    const event = LiveEventSchema.safeParse({ id, at: new Date(seconds * 1000).toISOString(), sourceIp, country: country(cc),
      hostKind: host === "0" ? null : kind, hostId, hostName: names?.get(host) ?? null,
      method, path: uri.replace(/\p{Cc}/gu, "\uFFFD").slice(0, 512), status });
    if (event.success) events.set(id, event.data);
  }
  return { seq: raw.seq, countries, counters: new Map(Object.entries(raw.countries)), events: [...events.values()].sort((a, b) => a.id - b.id) };
}
const sorted = (countries: Iterable<LiveCountry>) => [...countries].sort((a, b) => b.requests - a.requests || a.country.localeCompare(b.country));
function reset(current: Reading, before: Reading): boolean {
  return current.seq < before.seq || [...before.counters].some(([code, previous]) => {
    const next = current.counters.get(code);
    return (next?.[0] ?? 0) < previous[0] || (next?.[1] ?? 0) < previous[1];
  });
}

async function readJson(response: Response): Promise<unknown> {
  const limit = 1024 * 1024;
  if (!response.ok || Number(response.headers.get("Content-Length")) > limit) {
    await response.body?.cancel(); throw new Error("Live socket unavailable or oversized");
  }
  if (!response.body) throw new Error("Empty live response");
  const reader = response.body.getReader(), chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > limit) throw new Error("Live response too large");
      chunks.push(value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } finally { await reader.cancel(); }
}

export function createLiveFeed(deps: { fetch?: SocketFetch; clock?: MetricsClock; logger: Logger; db: DatabaseConnection; geoip: () => boolean }) {
  const clock = deps.clock ?? liveClock, socketFetch: SocketFetch = deps.fetch ?? ((url, options) => fetch(url, options));
  type Subscriber = { listener: (message: LiveMessage) => void; ready: boolean };
  type Session = { subscribers: Set<Subscriber>; timer?: MetricsTimer | undefined; controller?: AbortController | undefined;
    running: boolean; previous?: Reading | undefined; outage: boolean };
  let session: Session | undefined;
  const active = (s: Session) => session === s && s.subscribers.size > 0;
  const clear = (s: Session) => { if (s.timer) clock.clearTimeout(s.timer); s.timer = undefined; };
  const stop = (s: Session) => { clear(s); s.controller?.abort(); if (session === s) session = undefined; };
  const sample = async (s: Session) => {
    if (!active(s) || s.running) return;
    clear(s); s.running = true;
    const subscribers = [...s.subscribers], started = clock.now(), abort = new AbortController();
    s.controller = abort;
    const cancel = () => abort.abort();
    s.timer = clock.setTimeout(cancel, 800); s.timer.unref();
    let onAbort: (() => void) | undefined;
    const emit = (subscriber: Subscriber, message: LiveMessage) => {
      if (!active(s) || !s.subscribers.has(subscriber)) return;
      try { subscriber.listener(message); subscriber.ready = true; }
      catch { s.subscribers.delete(subscriber); if (!s.subscribers.size) stop(s); }
    };
    try {
      const cancelled = new Promise<never>((_, reject) => {
        onAbort = () => reject(new Error("Live read cancelled"));
        abort.signal.addEventListener("abort", onAbort, { once: true });
      });
      const after = s.previous && subscribers.every(subscriber => subscriber.ready) ? `?after=${s.previous.seq}` : "";
      const reading = (async () => readJson(await socketFetch(`http://localhost/live${after}`,
        { unix: METRICS_SOCKET, signal: abort.signal, redirect: "error" })))();
      const value = await Promise.race([reading, cancelled]);
      if (!active(s)) return;
      const current = parseReading(value, deps.db);
      const at = new Date(clock.now()).toISOString(), before = s.previous;
      const snapshot = LiveSnapshotSchema.parse({ at, available: true, geoip: deps.geoip(),
        countries: sorted(current.countries.values()), events: current.events.slice(-LIVE_EVENTS_MAX) });
      let tick: LiveTick | undefined;
      if (before && !s.outage && !reset(current, before)) {
        const countries = sorted([...current.countries].map(([code, next]) => ({ country: next.country,
          requests: next.requests - (before.countries.get(code)?.requests ?? 0), stopped: next.stopped - (before.countries.get(code)?.stopped ?? 0),
        })).filter(cc => cc.requests || cc.stopped));
        const events = current.events.filter(event => event.id > before.seq).slice(-LIVE_EVENTS_MAX);
        tick = LiveTickSchema.parse({ at, available: true, countries, events, dropped: current.seq - before.seq - events.length });
      }
      s.previous = current; s.outage = false;
      for (const subscriber of subscribers) emit(subscriber, tick && subscriber.ready ? { event: "tick", data: tick } : { event: "snapshot", data: snapshot });
    } catch {
      if (!active(s)) return;
      if (!s.outage) deps.logger.warn("Live counters unavailable; retrying while viewers are connected");
      s.outage = true; s.previous = undefined;
      const at = new Date(clock.now()).toISOString();
      for (const subscriber of subscribers) emit(subscriber, subscriber.ready
        ? { event: "tick", data: LiveTickSchema.parse({ at, available: false, countries: [], events: [], dropped: 0 }) }
        : { event: "snapshot", data: LiveSnapshotSchema.parse({ at, available: false, geoip: deps.geoip(), countries: [], events: [] }) });
    } finally {
      if (onAbort) abort.signal.removeEventListener("abort", onAbort);
      clear(s); s.controller = undefined; s.running = false;
      if (active(s)) {
        const pending = [...s.subscribers].some(subscriber => !subscriber.ready);
        s.timer = clock.setTimeout(() => { s.timer = undefined; void sample(s); }, pending ? 0 : Math.max(0, 1000 - (clock.now() - started)));
        s.timer.unref();
      }
    }
  };
  return {
    subscribe(listener: (message: LiveMessage) => void): () => void {
      const s = session ??= { subscribers: new Set(), running: false, outage: false };
      const subscriber = { listener, ready: false }; s.subscribers.add(subscriber);
      void sample(s);
      return () => { s.subscribers.delete(subscriber); if (!s.subscribers.size) stop(s); };
    },
    stop() { if (session) { session.subscribers.clear(); stop(session); } },
  };
}
export type LiveFeed = ReturnType<typeof createLiveFeed>;
