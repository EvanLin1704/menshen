import { join } from "node:path";
import { openDatabase } from "../adapters/sqlite";
import { createTestLayout } from "../testing/fixtures";
import { migrateCore } from "../main";
import { createLogger } from "../adapters/logger";
import { createEventBus } from "../events/bus";
import { createIntelStore } from "./store";
import type { Clock } from "./scheduler";
export const fixture = async (name: string) => Buffer.from(await Bun.file(new URL(`fixtures/${name}`, import.meta.url)).arrayBuffer());
export function intelFixture() {
  const layout = createTestLayout(), db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files);
  migrateCore(db);
  let time = Date.parse("2026-10-30T12:00:00Z");
  const now = () => new Date(time);
  const timers = new Map<{ unref(): unknown }, { callback: () => void; at: number }>();
  let unrefs = 0;
  const clock: Clock = { now, random: () => .5,
    setTimer(callback, delay) { const handle = { unref() { unrefs++; } }; timers.set(handle, { callback, at: time + delay }); return handle; },
    clearTimer(handle) { timers.delete(handle); }, sleep(delay, signal) { signal.throwIfAborted(); time += delay; return Promise.resolve(); } };
  const lines: string[] = [], logger = createLogger("intel-test", (line) => { lines.push(line); });
  const store = createIntelStore(db, now), events = createEventBus({ db, now, logger });
  return { ...layout, db, now, clock, timers, store, events, logger, lines, unrefs: () => unrefs,
    advance(ms: number) { time += ms; for (const [handle, timer] of timers) if (timer.at <= time) { timers.delete(handle); timer.callback(); } },
    cleanup() { db.close(); layout.cleanup(); } };
}
