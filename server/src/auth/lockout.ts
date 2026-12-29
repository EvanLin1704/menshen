import { Email, IpAddress, TimestampSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { iso } from "./common";
import type { EventBus } from "../events/bus";
import { emitSafely, loginFailedBurst } from "../events/emitters";
import { createLogger } from "../adapters/logger";
import type { Logger } from "../adapters/logger";

const WINDOW = 15 * 60 * 1000;
const Attempt = z.strictObject({ id: z.number().int(), ts: TimestampSchema, success: z.union([z.literal(0), z.literal(1)]), reason: z.string() });
function locked(rows: z.infer<typeof Attempt>[], limit: number, now: number, reset: boolean): boolean {
  let failures: number[] = [], until = 0;
  for (const row of rows) {
    const time = Date.parse(row.ts);
    if (reset && row.success) { failures = []; until = 0; continue; }
    if (row.success || row.reason === "locked" || time < until) continue;
    failures = failures.filter((at) => at > time - WINDOW);
    failures.push(time);
    if (failures.length >= limit) { until = time + WINDOW; failures = []; }
  }
  return now < until;
}
export function createLockout(db: DatabaseConnection, now: () => number,
  deps: { events?: EventBus; logger?: Logger; loginAnomalies?: () => boolean } = {}) {
  const logger = deps.logger ?? createLogger("auth-lockout");
  return {
    isLocked(email: string, ip: string): boolean {
      const since = iso(now() - 2 * WINDOW);
      const emailRows = z.array(Attempt).parse(db.query("SELECT id, ts, success, reason FROM login_attempts WHERE email = ? AND ts > ? ORDER BY id", [Email.parse(email), since]));
      const ipRows = z.array(Attempt).parse(db.query("SELECT id, ts, success, reason FROM login_attempts WHERE ip = ? AND ts > ? ORDER BY id", [IpAddress.parse(ip), since]));
      return locked(emailRows, 5, now(), true) || locked(ipRows, 20, now(), false);
    },
    record(email: string, ip: string, success: boolean, reason: "password" | "totp" | "locked" | "success"): void {
      const observe = !!deps.events && !success && reason !== "locked";
      const wasLocked = observe && this.isLocked(email, ip);
      db.execute("INSERT INTO login_attempts (ts, email, ip, success, reason) VALUES (?, ?, ?, ?, ?)",
        [iso(now()), Email.parse(email), IpAddress.parse(ip), Number(success), reason]);
      if (observe && !wasLocked) emitSafely(deps.events, logger, () => {
        if (deps.loginAnomalies?.() !== false && this.isLocked(email, ip)) return loginFailedBurst(email, ip);
      });
    },
    prune(): void { db.execute("DELETE FROM login_attempts WHERE ts < ?", [iso(now() - 30 * 24 * 60 * 60 * 1000)]); },
  };
}
