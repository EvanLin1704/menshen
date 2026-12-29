import type { Hono } from "hono";
import { MetricsQuerySchema, MetricsResponseSchema } from "@npc/shared";
import type { AuthGuard } from "../auth";
import { query } from "../auth";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import { createMetricsStore } from "./store";
import { createMetricsSampler } from "./sampler";
import type { FileSystem } from "../adapters/fs";
import { METRICS_SOCKET } from "../nginx/render/metrics";

export function removeStaleMetricsSocket(files: FileSystem, logger: Logger, path: string = METRICS_SOCKET): void {
  if (!files.exists(path)) return;
  files.remove(path);
  logger.warn("Removed a stale nginx metrics socket before starting nginx", { path });
}

export function createMetricsArea(deps: { db: DatabaseConnection; logger: Logger; now: () => Date }) {
  const store = createMetricsStore(deps.db);
  const sampler = createMetricsSampler({ store, logger: deps.logger, clock: {
    now: () => deps.now().getTime(), setTimeout: (callback, ms) => setTimeout(callback, ms),
    clearTimeout: timer => clearTimeout(timer as ReturnType<typeof setTimeout>),
  } });
  return { ...sampler, read: (input: Parameters<typeof store.read>[0]) => store.read(input, deps.now().getTime()) };
}
export function registerMetrics(app: Hono, area: ReturnType<typeof createMetricsArea>, requireAuth: AuthGuard): void {
  app.get("/metrics", requireAuth("viewer"), c => c.json(MetricsResponseSchema.parse(area.read(query(c, MetricsQuerySchema)))));
}
