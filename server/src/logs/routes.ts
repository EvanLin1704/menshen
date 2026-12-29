import type { Hono } from "hono";
import { AccessLogQuerySchema } from "@npc/shared";
import type { AuthGuard } from "../auth";
import { query } from "../auth";
import type { createAccessLogReader } from "./reader";

export function registerAccessLogs(app: Hono, reader: ReturnType<typeof createAccessLogReader>, guard: AuthGuard): void {
  app.get("/logs/access", guard("viewer"), (c) => c.json(reader.read(query(c, AccessLogQuerySchema))));
}
