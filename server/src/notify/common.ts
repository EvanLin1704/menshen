import { z } from "@npc/shared";
import { ApiError } from "../hosts/http";
import type { DatabaseConnection } from "../adapters/sqlite";

export interface NotifyClock {
  now(): Date;
  timer(callback: () => void, delayMs: number): () => void;
}
export function notificationClock(now: () => Date): NotifyClock {
  return { now, timer(callback, delayMs) {
    const timer = setTimeout(callback, Math.max(0, delayMs)); timer.unref();
    return () => clearTimeout(timer);
  } };
}
export function parse<T extends z.ZodType>(schema: T, value: unknown): z.output<T> {
  const result = schema.safeParse(value);
  if (!result.success) throw new ApiError(422, "validation", "Invalid notification request");
  return result.data;
}
export function atomic<T>(db: DatabaseConnection, work: () => T): T {
  db.execute("SAVEPOINT notification_write");
  try { const result = work(); db.execute("RELEASE notification_write"); return result; }
  catch (error) { db.execute("ROLLBACK TO notification_write"); db.execute("RELEASE notification_write"); throw error; }
}
export class DeliveryError extends Error {
  constructor(message: string, readonly retryAfterMs = 0) { super(message); }
}
export const deliveryError = (error: unknown): string => error instanceof DeliveryError ? error.message.slice(0, 500) : "Notification delivery failed";
export function abortable<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => reject(new DeliveryError("Notification delivery aborted"));
    if (signal.aborted) { abort(); void work.catch(() => {}); return; }
    signal.addEventListener("abort", abort, { once: true });
    void work.then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}
export function delay(clock: NotifyClock, ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new DeliveryError("Notification delivery aborted")); return; }
    const finish = () => { signal.removeEventListener("abort", abort); resolve(); };
    const cancel = clock.timer(finish, ms);
    const abort = () => { cancel(); signal.removeEventListener("abort", abort); reject(new DeliveryError("Notification delivery aborted")); };
    signal.addEventListener("abort", abort, { once: true });
  });
}
