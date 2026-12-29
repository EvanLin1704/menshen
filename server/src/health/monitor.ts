import type { HealthState, HealthStatus } from "@npc/shared";
import type { Logger } from "../adapters/logger";
import type { EventBus } from "../events/bus";
import { emitSafely, hostDown, hostRecovered } from "../events/emitters";
import type { NotifyClock } from "../notify/common";
import type { HealthProbe, HealthResult, HealthTarget } from "./probe";
import { healthKey, targetText } from "./store";
import type { HealthStore } from "./store";

export const CHECK_MS = 60_000, CONFIRM_MS = 10_000, STARTUP_GRACE_MS = 120_000, FLAP_WINDOW_MS = 3_600_000;
export const FAILURES_FOR_DOWN = 3, SUCCESSES_FOR_UP = 2, FLAP_OUTAGES = 3, SUCCESSES_WHEN_FLAPPING = 10;
const STAGGER_MS = 250, STAGGER_LIMIT_MS = 30_000;

interface Entry {
  target: HealthTarget; state: HealthState; since: string | null; checkedAt: string | null; last: HealthResult | null;
  failures: number; failingSince: Date | null; successes: number; answeringSince: Date | null; outages: number[]; cancel: () => void;
}

export function createHealthMonitor(deps: { store: HealthStore; probe: HealthProbe; events: EventBus; logger: Logger; clock: NotifyClock }) {
  const { store, probe, events, logger, clock } = deps;
  const entries = new Map<string, Entry>(), running = new Set<Promise<void>>(), abort = new AbortController();
  let started = false, stopped = false, graceUntil = 0;

  const schedule = (entry: Entry, delayMs: number) => {
    entry.cancel();
    entry.cancel = clock.timer(() => {
      const work = check(entry).finally(() => { running.delete(work); });
      running.add(work);
    }, delayMs);
  };
  const flapping = (entry: Entry, now: number) => entry.outages.filter((at) => at > now - FLAP_WINDOW_MS).length >= FLAP_OUTAGES;
  const change = (entry: Entry, state: "up" | "down", since: Date) => {
    entry.state = state; entry.since = since.toISOString();
    store.save(entry.target, { state, since: entry.since });
  };
  const record = (entry: Entry, result: HealthResult): number => {
    const now = clock.now(), { target } = entry;
    entry.checkedAt = now.toISOString(); entry.last = result;
    if (result.error === null) {
      entry.failures = 0; entry.failingSince = null; entry.successes++; entry.answeringSince ??= now;
      const unstable = flapping(entry, now.getTime());
      if (entry.state === "pending") change(entry, "up", now);
      else if (entry.state === "down" && entry.successes >= (unstable ? SUCCESSES_WHEN_FLAPPING : SUCCESSES_FOR_UP)) {
        const downSince = entry.since ?? entry.answeringSince.toISOString(), back = entry.answeringSince;
        change(entry, "up", back);
        logger.info("Health check recovered", { kind: target.kind, id: target.id });
        emitSafely(events, logger, () => hostRecovered(target, targetText(target), downSince, back));
      }
      return entry.state === "down" && !unstable ? CONFIRM_MS : CHECK_MS;
    }
    entry.successes = 0; entry.answeringSince = null; entry.failures++; entry.failingSince ??= now;
    if (entry.state !== "down" && entry.failures >= FAILURES_FOR_DOWN && now.getTime() >= graceUntil) {
      const error = result.error, since = entry.failingSince;
      change(entry, "down", since);
      entry.outages = [...entry.outages.filter((at) => at > now.getTime() - FLAP_WINDOW_MS), now.getTime()];
      logger.warn("Health check failed", { kind: target.kind, id: target.id, error, httpStatus: result.httpStatus });
      emitSafely(events, logger, () => hostDown(target, targetText(target), { error, httpStatus: result.httpStatus, failures: entry.failures, since }));
    }
    return entry.state === "down" ? CHECK_MS : CONFIRM_MS;
  };
  const check = async (entry: Entry): Promise<void> => {
    const { target } = entry;
    const result = await probe(target, abort.signal).catch((): HealthResult => ({ error: "other", httpStatus: null }));
    if (stopped || entry.target !== target || entries.get(healthKey(target.kind, target.id)) !== entry) return;
    let next = CHECK_MS;
    try { next = record(entry, result); }
    catch (error) { logger.error("Health check could not be recorded", { kind: target.kind, id: target.id, error: String(error) }); }
    schedule(entry, next);
  };
  const synchronise = () => {
    if (!started || stopped) return;
    const targets = new Map(store.targets().map((target) => [healthKey(target.kind, target.id), target])), stored = store.states();
    for (const [key, entry] of entries) if (!targets.has(key)) { entry.cancel(); entries.delete(key); }
    for (const key of stored.keys()) if (!targets.has(key)) { const [kind, id] = key.split(":"); store.remove(kind === "proxy" ? "proxy" : "stream", Number(id)); }
    let position = 0;
    for (const [key, target] of targets) {
      const entry = entries.get(key);
      if (!entry) {
        const known = stored.get(key);
        const added: Entry = { target, state: known?.state ?? "pending", since: known?.since ?? null, checkedAt: null, last: null,
          failures: 0, failingSince: null, successes: 0, answeringSince: null, outages: [], cancel: () => {} };
        entries.set(key, added); schedule(added, Math.min(position++ * STAGGER_MS, STAGGER_LIMIT_MS));
      } else if (JSON.stringify(entry.target) !== JSON.stringify(target)) {
        Object.assign(entry, { target, failures: 0, failingSince: null, successes: 0, answeringSince: null });
        schedule(entry, 0);
      }
    }
  };
  const sync = () => { try { synchronise(); } catch (error) { logger.error("Health checks could not be updated", { error: String(error) }); } };
  return {
    sync,
    start() { if (started || stopped) return; started = true; graceUntil = clock.now().getTime() + STARTUP_GRACE_MS; sync(); },
    status(): HealthStatus[] {
      return [...entries.values()].map(({ target, state, since, checkedAt, last }) => ({ kind: target.kind, id: target.id, state, since, checkedAt,
        error: last?.error ?? null, httpStatus: last?.httpStatus ?? null }));
    },
    async stop() { stopped = true; for (const entry of entries.values()) entry.cancel(); abort.abort(); await Promise.allSettled(running); },
  };
}
export type HealthMonitor = ReturnType<typeof createHealthMonitor>;
