import { randomInt } from "node:crypto";
import type { Certificate } from "@npc/shared";
import type { Logger } from "../adapters/logger";
import type { Principal } from "./types";
import { DAY, systemPrincipal } from "./types";
import type { EventBus } from "../events/bus";
import { certificateExpiring, certificateRenewalFailed, emitSafely } from "../events/emitters";

export interface RenewalClock {
  now(): Date;
  setTimeout(callback: () => void, delay: number): unknown;
  clearTimeout(timer: unknown): void;
}
export function createRenewalScheduler(deps: {
  service: { due(): number[]; renew(id: number, principal?: Principal): Promise<Certificate>; reloadFailed(id: number): Certificate;
    list?(query: unknown, principal: Principal): { items: Certificate[]; total: number } };
  reload: () => Promise<boolean | void>; logger: Logger; now: () => Date;
  clock?: RenewalClock; jitterMinute?: () => number; events?: EventBus;
}) {
  let events = deps.events;
  const clock: RenewalClock = deps.clock ?? {
    now: deps.now,
    setTimeout(callback, delay) { const timer = setTimeout(callback, delay); timer.unref(); return timer; },
    clearTimeout(timer) { clearTimeout(timer as ReturnType<typeof setTimeout>); },
  };
  let queue: Promise<unknown> = Promise.resolve();
  let sweep: Promise<void> | undefined;
  let timer: unknown;
  let running = false;
  let nextRunAt: string | null = null;
  const renew = (id: number, principal?: Principal): Promise<Certificate> => {
    const result = queue.then(async () => {
      let item: Certificate | undefined;
      let failure: unknown;
      try {
        item = await deps.service.renew(id, principal);
        if (item.status === "issued") {
          try {
            if (await deps.reload() === false) throw new Error("nginx reload failed");
          } catch {
            item = deps.service.reloadFailed(id);
            deps.logger.error("Certificate renewal reload failed", { certificateId: id });
          }
        }
        failure = item.lastError ?? (item.status === "failed" ? "Certificate renewal failed" : undefined);
        return item;
      } catch (error) { failure = error; throw error; }
      finally {
        if (failure !== undefined) emitSafely(events, deps.logger, () => certificateRenewalFailed(item ?? { id, name: `Certificate ${id}` }, failure));
      }
    });
    queue = result.catch(() => undefined);
    return result;
  };
  const check = (): Promise<void> => {
    sweep ??= (async () => {
      for (const id of deps.service.due()) {
        try { await renew(id); }
        catch { deps.logger.error("Scheduled certificate renewal failed", { certificateId: id }); }
      }
      if (events && deps.service.list) {
        for (let page = 1; ; page++) {
          const batch = deps.service.list({ page, perPage: 200 }, systemPrincipal);
          for (const item of batch.items) {
            if (!item.notAfter || item.status === "revoked") continue;
            const daysLeft = (Date.parse(item.notAfter) - deps.now().getTime()) / DAY;
            if (daysLeft < 7) emitSafely(events, deps.logger, () => certificateExpiring(item, daysLeft));
          }
          if (!batch.items.length || page * 200 >= batch.total) break;
        }
      }
    })().finally(() => { sweep = undefined; });
    return sweep;
  };
  const schedule = () => {
    if (!running) return;
    const minute = deps.jitterMinute?.() ?? randomInt(0, 60);
    if (!Number.isInteger(minute) || minute < 0 || minute > 59) throw new Error("Invalid renewal jitter minute");
    const due = new Date(clock.now().getTime() + DAY);
    due.setUTCMinutes(minute, 0, 0);
    nextRunAt = due.toISOString();
    timer = clock.setTimeout(() => {
      void check().catch(() => deps.logger.error("Renewal sweep failed")).finally(schedule);
    }, due.getTime() - clock.now().getTime());
  };
  return {
    check, renew,
    connectEvents(bus: EventBus) { events = bus; },
    async start() { if (running) return; running = true; try { await check(); } finally { schedule(); } },
    stop() { running = false; clock.clearTimeout(timer); nextRunAt = null; },
    nextRunAt: () => nextRunAt,
  };
}
