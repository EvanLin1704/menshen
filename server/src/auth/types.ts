import { RoleSchema, IdSchema, TokenScopesSchema, z } from "@npc/shared";
import type { MiddlewareHandler } from "hono";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import type { SecretBox } from "../adapters/secrets";
import type { Logger } from "../adapters/logger";
import type { EventBus } from "../events/bus";

export const PrincipalSchema = z.strictObject({
  kind: z.enum(["user", "api_token", "system"]), userId: IdSchema.optional(), role: RoleSchema,
  tokenScopes: TokenScopesSchema.optional(), label: z.string().min(1).max(256),
});
export type Principal = z.infer<typeof PrincipalSchema>;
export type AuthGuard = (min: z.infer<typeof RoleSchema>, access?: "background") => MiddlewareHandler;
export interface AuditRecord {
  actor: Principal; action: string; objectType: string; objectId?: number; summary: string;
  diff?: unknown; ip?: string; requestId?: string;
}
export interface AuditService { record(entry: AuditRecord): void }
export interface AuthDependencies {
  db: DatabaseConnection; files: FileSystem; secrets: SecretBox; logger: Logger; now: () => number;
  events?: EventBus; loginAnomalies?: () => boolean;
}

declare module "hono" {
  interface ContextVariableMap {
    principal: Principal;
    authSessionId: string | undefined;
    authTokenId: number | undefined;
    requestId: string;
  }
}
