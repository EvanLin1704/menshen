import { ApiErrorCode } from "@npc/shared";
import type { Context, MiddlewareHandler } from "hono";
import { AuthError, requestIp } from "./common";

const attempts = 10, windowMs = 60000, maxBuckets = 10000;
function refuse(c: Context, waitMs: number): AuthError {
  c.header("Retry-After", String(Math.max(1, Math.ceil(waitMs / 1000))));
  return new AuthError(429, ApiErrorCode.RateLimited, "Too many requests");
}

export function createRateLimiter(now: () => number) {
  const buckets = new Map<string, { count: number; until: number }>();
  return (group: string, personal = false): MiddlewareHandler => async (c, next) => {
    const time = now();
    for (const [key, bucket] of buckets) if (time >= bucket.until) buckets.delete(key);
    const keys = [`${group}:ip:${requestIp(c)}`];
    const userId = personal ? c.get("principal").userId : undefined;
    if (userId !== undefined) keys.push(`${group}:user:${userId}`);
    for (const key of keys) {
      const bucket = buckets.get(key);
      if ((bucket?.count ?? 0) >= attempts || (!bucket && buckets.size >= maxBuckets)) throw refuse(c, (bucket?.until ?? time + windowMs) - time);
    }
    for (const key of keys) {
      const bucket = buckets.get(key);
      buckets.set(key, { count: (bucket?.count ?? 0) + 1, until: bucket?.until ?? time + windowMs });
    }
    await next();
  };
}

export function createFailureLimiter(now: () => number) {
  const buckets = new Map<string, { count: number; until: number }>();
  const prune = () => { const time = now(); for (const [key, bucket] of buckets) if (time >= bucket.until) buckets.delete(key); return time; };
  return {
    check(c: Context): void {
      const time = prune(), bucket = buckets.get(requestIp(c));
      if (bucket && bucket.count >= attempts) throw refuse(c, bucket.until - time);
    },
    record(c: Context): void {
      const time = prune(), key = requestIp(c), bucket = buckets.get(key);
      const oldest = buckets.keys().next();
      if (!bucket && buckets.size >= maxBuckets && !oldest.done) buckets.delete(oldest.value);
      buckets.set(key, { count: (bucket?.count ?? 0) + 1, until: bucket?.until ?? time + windowMs });
    },
  };
}

export function createCallLimiter(now: () => number, limits: { perMinute: number; concurrent: number }) {
  const calls = new Map<number, { starts: number[]; active: number }>();
  return { enter(c: Context, id: number): () => void {
    const time = now();
    for (const [key, entry] of calls) {
      entry.starts = entry.starts.filter((start) => time - start < windowMs);
      if (!entry.active && !entry.starts.length) calls.delete(key);
    }
    const entry = calls.get(id) ?? { starts: [], active: 0 };
    if (entry.active >= limits.concurrent) throw refuse(c, 1000);
    if (entry.starts.length >= limits.perMinute) throw refuse(c, entry.starts[0]! + windowMs - time);
    entry.starts.push(time); entry.active++; calls.set(id, entry);
    let released = false;
    return () => { if (!released) { released = true; entry.active--; } };
  } };
}
