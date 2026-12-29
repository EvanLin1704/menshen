import { AuditPageSchema, AuditQuerySchema } from "@npc/shared";
import type { Hono } from "hono";
import type { AuthGuard } from "../auth";
import { query } from "../auth";
import type { createAuditService } from "./service";

export { createAuditService, redact } from "./service";
export type { AuditService, AuditRecord } from "../auth";
export function registerAudit(app: Hono, deps: { audit: ReturnType<typeof createAuditService> }, guard: AuthGuard): void {
  app.get("/api/v1/audit", guard("viewer"), (c) => c.json(AuditPageSchema.parse(deps.audit.list(query(c, AuditQuerySchema)))));
}
