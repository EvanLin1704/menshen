import { join } from "node:path";
import { defaultRouting } from "@npc/shared";
import type { ChannelInput } from "@npc/shared";
import type { EventInput } from "../events/bus";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createSecretBox } from "../adapters/secrets";
import { createLogger } from "../adapters/logger";
import { migrateCore } from "../main";
import { createSettingsStore } from "../settings/service";
import { createEventBus } from "../events/bus";
import { createChannels } from "./channels";
import { createOutbox } from "./outbox";
import type { NotifyClock } from "./common";

export const botToken = `123456789:${"a".repeat(35)}`;
export const telegramInput: ChannelInput = { kind: "telegram", name: "Operations", enabled: true, config: { chatId: "12345", threadId: null },
  threshold: "low", digestHour: 8, quietFrom: null, quietTo: null, routing: { ...defaultRouting }, secret: botToken };
export const emailInput: ChannelInput = { ...telegramInput, kind: "email", config: { host: "smtp.example.test", port: 587, security: "starttls", username: "operator",
  from: "npc@example.test", recipients: { critical: ["critical@example.test"], high: ["high@example.test"], medium: [], low: ["low@example.test"] } }, secret: "smtp-secret-fixture" };
export async function settle() { for (let i = 0; i < 30; i++) await Promise.resolve(); }
export class TestClock implements NotifyClock {
  private at: number;
  private sequence = 0;
  readonly timers = new Map<number, { at: number; callback: () => void }>();
  constructor(stamp = "2026-10-30T00:00:00.000Z") { this.at = Date.parse(stamp); }
  now = () => new Date(this.at);
  timer = (callback: () => void, ms: number) => {
    const id = ++this.sequence; this.timers.set(id, { at: this.at + Math.max(0, ms), callback });
    return () => { this.timers.delete(id); };
  };
  async advance(ms: number) {
    const end = this.at + ms; await settle();
    for (;;) {
      const next = [...this.timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      this.at = next[1].at; this.timers.delete(next[0]); next[1].callback(); await settle();
    }
    this.at = end; await settle();
  }
}
export function notifyFixture(stamp?: string) {
  const layout = createTestLayout(); const clock = new TestClock(stamp);
  const db = openDatabase(join(layout.config.dataDir, "notify.sqlite"), layout.files); migrateCore(db);
  const lines: string[] = []; const logger = createLogger("notify-test", (line) => lines.push(line));
  const secrets = createSecretBox(Buffer.alloc(32, 7));
  const settings = createSettingsStore(db, layout.files, layout.config.dataDir, clock.now, secrets);
  const events = createEventBus({ db, logger, now: clock.now });
  const channels = createChannels({ db, secrets, now: clock.now, settings: () => settings.read().notifications });
  const outbox = createOutbox({ db, clock });
  const emit = (input: Partial<EventInput> = {}) => events.emit({ type: "config_drift", severity: "high", title: "Fixture event", ...input });
  return { ...layout, db, clock, lines, logger, secrets, settings, events, channels, outbox, emit,
    cleanup() { db.close(); layout.cleanup(); } };
}
