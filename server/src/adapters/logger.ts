import { randomUUID } from "node:crypto";
import type { MiddlewareHandler } from "hono";

export interface Logger {
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
}

function redact(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  if (Array.isArray(value)) return value.map((item: unknown) => redact(item, seen));
  return Object.fromEntries(Object.entries(value).map(([key, item]: [string, unknown]) =>
    [key, /token|password|secret|key|authorization/i.test(key) ? "[REDACTED]" : redact(item, seen)]));
}

export function createLogger(component: string, write: (line: string) => void = (line) => { process.stdout.write(line); }): Logger {
  const log = (level: string, msg: string, fields: Record<string, unknown> = {}) => {
    write(JSON.stringify({ ...redact(fields) as Record<string, unknown>, ts: new Date().toISOString(), level, msg, component }) + "\n");
  };
  return { info: (msg, fields) => log("info", msg, fields),
    warn: (msg, fields) => log("warn", msg, fields), error: (msg, fields) => log("error", msg, fields) };
}

export function requestLogger(logger: Logger): MiddlewareHandler {
  return async (context, next) => {
    const requestId = context.req.header("X-Request-Id") || randomUUID();
    context.header("X-Request-Id", requestId);
    context.set("requestId", requestId);
    const started = performance.now();
    try { await next(); } finally {
      logger.info("request", { requestId, method: context.req.method, path: context.req.path,
        status: context.res.status, durationMs: performance.now() - started });
    }
  };
}
