import { z } from "zod";
import { IdSchema, TimestampSchema } from "./api";

export const HealthCheckPath = z.string().min(1).max(512).regex(/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*(?![\s\S])/,
  "Use a path starting with /, optionally with a query, at most 512 characters; no spaces, #, quotes or backslashes.")
  .describe("Request path of the health check, starting with /, optionally with a query.");
const healthCheck = z.boolean().describe("Check the destination every minute and notify the administrator when it goes down or comes back.");
export const proxyHealthFields = { healthCheck, healthCheckPath: HealthCheckPath };
export const proxyHealthInputFields = { healthCheck: healthCheck.default(false), healthCheckPath: HealthCheckPath.default("/") };
export const streamHealthFields = { healthCheck };
export const streamHealthInputFields = { healthCheck: healthCheck.default(false) };

export const HealthKindSchema = z.enum(["proxy", "stream"]);
export const HealthStateSchema = z.enum(["pending", "up", "down"]);
export const HealthErrorSchema = z.enum(["refused", "timeout", "name_not_found", "unreachable", "closed", "tls", "http_status", "other"]);
export const HealthStatusSchema = z.strictObject({
  kind: HealthKindSchema, id: IdSchema, state: HealthStateSchema, since: TimestampSchema.nullable(), checkedAt: TimestampSchema.nullable(),
  error: HealthErrorSchema.nullable(), httpStatus: z.number().int().min(100).max(999).nullable(),
});
export const HealthStatusesSchema = z.strictObject({ items: z.array(HealthStatusSchema) });
export type HealthKind = z.infer<typeof HealthKindSchema>;
export type HealthState = z.infer<typeof HealthStateSchema>;
export type HealthError = z.infer<typeof HealthErrorSchema>;
export type HealthStatus = z.infer<typeof HealthStatusSchema>;
export type HealthStatuses = z.infer<typeof HealthStatusesSchema>;
