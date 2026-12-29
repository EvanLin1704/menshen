/* eslint-disable security/detect-object-injection -- Counter keys are selected from the fixed fields allowlist; no arbitrary property is used. */
import { MetricsHostIdSchema, z } from "@npc/shared";
import type { Logger } from "../adapters/logger";
import { METRICS_SOCKET } from "../nginx/render/metrics";
import { fields, MINUTE, zero } from "./store";
import type { Counts, MetricsStore } from "./store";

export interface MetricsTimer { unref(): unknown }
export interface MetricsClock {
  now(): number;
  setTimeout(callback: () => void, ms: number): MetricsTimer;
  clearTimeout(timer: MetricsTimer): void;
}
export type SocketFetch = (url: string, options: { unix: string; signal: AbortSignal; redirect: "error" }) => Promise<Response>;
const realClock: MetricsClock = {
  now: Date.now, setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: timer => clearTimeout(timer as ReturnType<typeof setTimeout>),
};
const CounterSchema = z.record(z.string().max(64), z.number().finite().nonnegative().max(Number.MAX_SAFE_INTEGER));
export function parseCounters(value: unknown): Map<string, Counts> {
  const result = new Map<string, Counts>();
  for (const [key, count] of Object.entries(CounterSchema.parse(value))) {
    const split = key.lastIndexOf(":"), hostId = MetricsHostIdSchema.parse(key.slice(0, split)), name = key.slice(split + 1);
    const field = fields.find(field => field === name);
    if (!field) throw new Error("Unknown metrics counter");
    const counts = result.get(hostId) ?? zero(); counts[field] = count; result.set(hostId, counts);
  }
  return result;
}
export function counterDeltas(current: Map<string, Counts>, previous: Map<string, Counts>): Map<string, Counts> {
  return new Map([...current].map(([host, counts]) => {
    const before = previous.get(host) ?? zero(), delta = zero();
    for (const field of fields) delta[field] = counts[field] >= before[field] ? counts[field] - before[field] : counts[field];
    return [host, delta];
  }));
}

export function createMetricsSampler(deps: { store: MetricsStore; logger: Logger; clock?: MetricsClock; fetch?: SocketFetch }) {
  const clock = deps.clock ?? realClock, socketFetch: SocketFetch = deps.fetch ?? ((url, options) => fetch(url, options));
  let timer: MetricsTimer | undefined, controller: AbortController | undefined, running: Promise<void> | undefined;
  let started = false, stopped = false, outage = false, previous: Map<string, Counts> | undefined;
  const clear = () => { if (timer) clock.clearTimeout(timer); timer = undefined; };
  const later = (callback: () => void, ms: number) => { clear(); timer = clock.setTimeout(callback, ms); timer.unref(); };
  const schedule = () => { if (!stopped) later(() => { timer = undefined; running = sample(); }, MINUTE - clock.now() % MINUTE); };
  const sample = async () => {
    const sampledAt = clock.now();
    const abort = new AbortController(); controller = abort;
    let cancel: (() => void) | undefined;
    try {
      deps.store.retain(sampledAt);
      later(() => abort.abort(), 1500);
      const cancelled = new Promise<never>((_, reject) => {
        cancel = () => reject(new Error("Metrics read cancelled"));
        abort.signal.addEventListener("abort", cancel, { once: true });
      });
      const read = async () => {
        const response = await socketFetch("http://localhost/counters", { unix: METRICS_SOCKET, signal: abort.signal, redirect: "error" });
        if (!response.ok) throw new Error("Metrics socket unavailable");
        const body = await response.text();
        if (body.length > 16 * 1024 * 1024) throw new Error("Metrics snapshot too large");
        return parseCounters(JSON.parse(body) as unknown);
      };
      const current = await Promise.race([read(), cancelled]);
      if (stopped) return;
      if (previous) {
        const deltas = counterDeltas(current, previous);
        for (const host of deps.store.hosts().keys()) if (!deltas.has(host)) deltas.set(host, zero());
        deps.store.write(Math.floor(sampledAt / MINUTE) * MINUTE - MINUTE, deltas, sampledAt);
      }
      previous = current;
      outage = false;
    } catch {
      if (!stopped && !outage) { deps.logger.warn("Metrics sampling unavailable; retrying next minute"); outage = true; }
    } finally {
      if (cancel) abort.signal.removeEventListener("abort", cancel);
      clear(); controller = undefined;
      schedule();
    }
  };
  return {
    start() { if (!started && !stopped) { started = true; schedule(); } },
    async stop() { stopped = true; clear(); controller?.abort(); await running; },
  };
}
