import { z } from "zod";
import { IdSchema, TimestampSchema } from "./api";
import { Cidr } from "./grammars";

export const AccessLogKindSchema = z.enum(["http", "stream"]);
const clientIp = z.string().min(1).max(64);
const country = z.string().regex(/^[A-Z]{2}$/).nullable();
const status = z.number().int().min(0).max(999);
export const HttpAccessEntrySchema = z.strictObject({
  time: TimestampSchema, clientIp, country, hostId: IdSchema.nullable(),
  hostKind: z.enum(["proxy", "redirection", "dead", "default", "admin"]).nullable(),
  host: z.string().max(255), method: z.string().max(16), uri: z.string().max(2048), protocol: z.string().max(16),
  status, bytesSent: z.number().int().nonnegative(), requestTimeMs: z.number().nonnegative(),
  upstreamStatus: z.string().max(64).nullable(), userAgent: z.string().max(512), referer: z.string().max(512),
  tls: z.string().max(32).nullable(), stopped: z.boolean(),
});
export const StreamAccessEntrySchema = z.strictObject({
  time: TimestampSchema, clientIp, country, streamId: IdSchema.nullable(), listenPort: z.number().int().min(1).max(65535),
  protocol: z.enum(["tcp", "udp"]), status, bytesReceived: z.number().int().nonnegative(),
  bytesSent: z.number().int().nonnegative(), sessionTimeMs: z.number().nonnegative(), upstream: z.string().max(255).nullable(),
});
const queryBoolean = z.union([z.boolean(), z.enum(["true", "false"]).transform((value) => value === "true")]);
const queryId = z.coerce.number().pipe(IdSchema);
export const AccessLogQuerySchema = z.strictObject({
  kind: AccessLogKindSchema.default("http"), from: TimestampSchema.optional(), to: TimestampSchema.optional(),
  ip: Cidr.optional(), hostId: queryId.optional(), hostKind: z.enum(["proxy", "redirection", "dead"]).optional(), streamId: queryId.optional(),
  status: z.union([z.enum(["2xx", "3xx", "4xx", "5xx"]), z.coerce.number().int().min(100).max(599)]).optional(),
  stopped: queryBoolean.optional(), q: z.string().min(1).max(200).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100), cursor: z.string().max(512).optional(),
}).superRefine((value, ctx) => {
  if (value.kind === "http" && value.streamId !== undefined) ctx.addIssue({ code: "custom", path: ["streamId"], message: "streamId requires stream logs" });
  if (value.kind === "stream" && (value.hostId !== undefined || value.stopped !== undefined)) ctx.addIssue({ code: "custom", message: "hostId and stopped require HTTP logs" });
  if (value.hostKind !== undefined && value.hostId === undefined) ctx.addIssue({ code: "custom", path: ["hostKind"], message: "hostKind requires hostId" });
  if (value.from && value.to && Date.parse(value.from) > Date.parse(value.to)) ctx.addIssue({ code: "custom", message: "from must precede to" });
});
export const LOGS_DEFAULTS = { enabled: true, retentionDays: 7, maxTotalMiB: 1024 } as const;
export const LogsSettingsSchema = z.strictObject({
  enabled: z.boolean(), retentionDays: z.number().int().min(1).max(90), maxTotalMiB: z.number().int().min(64).max(10240),
});
const page = {
  nextCursor: z.string().max(512).nullable(), truncated: z.boolean(), scannedBytes: z.number().int().nonnegative(),
  oldestAt: TimestampSchema.nullable(), enabled: z.boolean(), retentionDays: z.number().int(), totalBytes: z.number().int().nonnegative(),
};
export const AccessLogPageSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("http"), items: z.array(HttpAccessEntrySchema).max(500), ...page }),
  z.strictObject({ kind: z.literal("stream"), items: z.array(StreamAccessEntrySchema).max(500), ...page }),
]);
export type AccessLogKind = z.infer<typeof AccessLogKindSchema>;
export type HttpAccessEntry = z.infer<typeof HttpAccessEntrySchema>;
export type StreamAccessEntry = z.infer<typeof StreamAccessEntrySchema>;
export type AccessLogQuery = z.infer<typeof AccessLogQuerySchema>;
export type AccessLogPage = z.infer<typeof AccessLogPageSchema>;
export type LogsSettings = z.infer<typeof LogsSettingsSchema>;
