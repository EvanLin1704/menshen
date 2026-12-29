import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { migrateCore } from "../main";
import { createSettingsStore } from "../settings/service";
import { createEventBus } from "../events/bus";
import { createAuditService } from "../audit";
import { createLogger } from "../adapters/logger";
import type { UpdatesClock } from "./scheduler";

export function testClock(at = "2026-10-30T00:00:00Z", random = .5) {
  let time = Date.parse(at), unrefs = 0;
  const timers = new Map<{ unref(): unknown }, { at: number; callback: () => void }>();
  const clock: UpdatesClock = { now: () => new Date(time), random: () => random,
    setTimer(callback, delay) { const handle = { unref() { unrefs++; } }; timers.set(handle, { at: time + delay, callback }); return handle; },
    clearTimer(handle) { timers.delete(handle); } };
  const flush = async () => { for (let i = 0; i < 50; i++) await Promise.resolve(); };
  return { clock, timers, unrefs: () => unrefs, flush,
    async advance(ms: number) {
      const target = time + ms;
      for (let steps = 0; ; steps++) {
        if (steps > 30000) throw new Error("Clock did not settle");
        const next = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
        if (!next || next[1].at > target) break;
        time = next[1].at; timers.delete(next[0]); next[1].callback(); await flush();
      }
      time = target; await flush();
    },
  };
}

export function updatesFixture(at?: string, random?: number) {
  const layout = createTestLayout(), driver = testClock(at, random);
  const db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files); migrateCore(db);
  const lines: string[] = [], now = () => driver.clock.now();
  const logger = createLogger("updates-test", (line) => lines.push(line));
  const settings = createSettingsStore(db, layout.files, layout.config.dataDir, now);
  settings.patch({ security: { geoip: { enabled: true }, trustedProxies: { manual: [], cloudflare: true } },
    updates: { autoApply: { hubRules: true, geoip: true, cloudflare: true, ipsRules: false } } }, () => {});
  return { ...layout, ...driver, db, now, logger, lines, settings,
    events: createEventBus({ db, now, logger }), audit: createAuditService(db, () => now().getTime()),
    cleanup() { db.close(); layout.cleanup(); } };
}
