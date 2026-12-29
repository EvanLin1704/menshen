import type { Hono } from "hono";
import { HealthStatusesSchema } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import type { AuthGuard } from "../auth";
import { noBody } from "../auth";
import type { EventBus } from "../events/bus";
import { notificationClock } from "../notify/common";
import type { NotifyClock } from "../notify/common";
import { createHealthMonitor } from "./monitor";
import type { HealthMonitor } from "./monitor";
import { createHealthProbe } from "./probe";
import type { HealthProbe } from "./probe";
import { createHealthStore } from "./store";

export function createHealthArea(deps: { db: DatabaseConnection; events: EventBus; logger: Logger; now: () => Date; probe?: HealthProbe; clock?: NotifyClock }): HealthMonitor {
  return createHealthMonitor({ store: createHealthStore(deps.db), probe: deps.probe ?? createHealthProbe(), events: deps.events, logger: deps.logger,
    clock: deps.clock ?? notificationClock(deps.now) });
}
export function registerHealth(app: Hono, monitor: Pick<HealthMonitor, "status">, guard: AuthGuard): void {
  app.get("/health-checks", guard("viewer", "background"), async (c) => { await noBody(c); return c.json(HealthStatusesSchema.parse({ items: monitor.status() })); });
}
