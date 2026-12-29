import { z } from "zod";
import { IdSchema, PageQuerySchema, TimestampSchema, pageSchema } from "./api";
import { Email, Hostname, Name } from "./grammars";
import { SeveritySchema } from "./intel";

export const ChannelKindSchema = z.enum(["telegram", "email"]);
export const DeliveryModeSchema = z.enum(["immediate", "digest", "off"]);
export const EventTypeSchema = z.enum([
  "advisory", "release_available", "hub_rules_updated", "certificate_renewal_failed", "certificate_expiring",
  "config_apply_failed", "config_rolled_back", "config_drift", "supervisor_restart", "waf_digest", "login_failed_burst",
  "login_new_admin_ip", "second_factor_disabled", "integrity_check_failed", "source_failed", "source_recovered",
  "data_update_applied", "data_update_rolled_back", "host_down", "host_recovered", "test",
]);
export type EventType = z.infer<typeof EventTypeSchema>;
export type DeliveryMode = z.infer<typeof DeliveryModeSchema>;
export const defaultRouting: Record<EventType, DeliveryMode> = {
  advisory: "immediate", release_available: "digest", hub_rules_updated: "digest", certificate_renewal_failed: "immediate",
  certificate_expiring: "immediate", config_apply_failed: "immediate", config_rolled_back: "immediate", config_drift: "immediate",
  supervisor_restart: "immediate", waf_digest: "digest", login_failed_burst: "immediate", login_new_admin_ip: "immediate",
  second_factor_disabled: "immediate", integrity_check_failed: "immediate", source_failed: "digest", source_recovered: "digest",
  data_update_applied: "digest", data_update_rolled_back: "immediate", host_down: "immediate", host_recovered: "immediate", test: "immediate",
};
const routingFields = Object.fromEntries(EventTypeSchema.options.map((type) => [type, DeliveryModeSchema])) as Record<EventType, typeof DeliveryModeSchema>;
export const RoutingSchema = z.strictObject(routingFields);

const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const hour = z.number().int().min(0).max(23);
const minute = z.number().int().min(0).max(1439).nullable();
const secret = z.string().min(1).max(1024);
const botToken = /^\d{6,12}:[A-Za-z0-9_-]{30,64}(?![\s\S])/;
function nonempty(value: object): boolean { return Object.values(value).some((item) => item !== undefined); }
function quietPair(value: { quietFrom?: number | null | undefined; quietTo?: number | null | undefined }): boolean {
  return (value.quietFrom === undefined && value.quietTo === undefined) ||
    (value.quietFrom === null && value.quietTo === null) ||
    (typeof value.quietFrom === "number" && typeof value.quietTo === "number");
}
export const TelegramConfigSchema = z.strictObject({
  chatId: z.string().min(1).max(21).regex(/^-?\d{1,20}(?![\s\S])/),
  threadId: z.number().int().positive().max(2147483647).nullable(),
});
export const EmailConfigSchema = z.strictObject({
  host: Hostname, port: z.number().int().min(1).max(65535), security: z.enum(["starttls", "tls"]),
  username: z.string().min(1).max(254).nullable(), from: Email,
  recipients: z.strictObject({ critical: z.array(Email).max(20), high: z.array(Email).max(20), medium: z.array(Email).max(20), low: z.array(Email).max(20) }),
}).refine((value) => Object.values(value.recipients).some((recipients) => recipients.length > 0), "Provide at least one email recipient");

const channelFields = {
  name: Name, enabled: z.boolean(), threshold: SeveritySchema, digestHour: hour,
  quietFrom: minute, quietTo: minute, routing: RoutingSchema,
};
const resourceFields = {
  id: IdSchema, hasSecret: z.boolean(), lastTestAt: TimestampSchema.nullable(), lastTestOk: z.boolean().nullable(),
  createdAt: TimestampSchema, updatedAt: TimestampSchema,
};
export const ChannelSchema = z.discriminatedUnion("kind", [
  z.strictObject({ ...channelFields, ...resourceFields, kind: z.literal("telegram"), config: TelegramConfigSchema }),
  z.strictObject({ ...channelFields, ...resourceFields, kind: z.literal("email"), config: EmailConfigSchema }),
]).refine(quietPair, "Provide both quiet hours or neither");
export const ChannelsSchema = z.strictObject({ items: z.array(ChannelSchema).max(50) });
export const ChannelInputSchema = z.discriminatedUnion("kind", [
  z.strictObject({ ...channelFields, kind: z.literal("telegram"), config: TelegramConfigSchema, secret: secret.regex(botToken) }),
  z.strictObject({ ...channelFields, kind: z.literal("email"), config: EmailConfigSchema, secret: secret.optional() }),
]).refine(quietPair, "Provide both quiet hours or neither").refine(
  (value) => value.kind !== "email" || value.config.username === null || value.secret !== undefined,
  "An authenticated SMTP channel requires a secret",
);
export const ChannelPatchSchema = z.strictObject({
  ...channelFields, config: z.union([TelegramConfigSchema, EmailConfigSchema]), secret: secret.nullable(),
}).partial().refine(nonempty, "Provide at least one channel field").refine(quietPair, "Patch both quiet hours together");
export const ChannelTestResultSchema = z.strictObject({
  ok: z.boolean(), error: z.string().max(500).nullable(), durationMs: count, testedAt: TimestampSchema,
});

export const EventSchema = z.strictObject({
  id: IdSchema, type: EventTypeSchema, severity: SeveritySchema, key: z.string().max(200), title: z.string().max(200), body: z.string().max(4000),
  data: z.record(z.string().max(64), z.unknown()).refine((value) => {
    try { return JSON.stringify(value).length <= 16384; } catch { return false; }
  }, "Event data must serialize to at most 16384 characters of JSON"),
  occurrences: count.min(1), delivery: DeliveryModeSchema, createdAt: TimestampSchema, lastSeenAt: TimestampSchema,
});
export const EventQuerySchema = PageQuerySchema.extend({
  type: EventTypeSchema.optional(), severity: SeveritySchema.optional(), from: TimestampSchema.optional(), to: TimestampSchema.optional(),
}).refine((value) => !value.from || !value.to || Date.parse(value.from) <= Date.parse(value.to), "from must be at or before to");
export const EventPageSchema = pageSchema(EventSchema);

export const OutboxStatusSchema = z.enum(["queued", "sent", "failed"]);
export const OutboxRowSchema = z.strictObject({
  id: IdSchema, channelId: IdSchema, eventId: IdSchema.nullable(), digestId: IdSchema.nullable(), status: OutboxStatusSchema,
  attempts: count, nextAttemptAt: TimestampSchema.nullable(), lastError: z.string().max(500).nullable(),
  sentAt: TimestampSchema.nullable(), createdAt: TimestampSchema,
});
export const OutboxQuerySchema = PageQuerySchema.extend({
  status: OutboxStatusSchema.optional(), channelId: z.coerce.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(),
});
export const OutboxPageSchema = pageSchema(OutboxRowSchema);
export const NotificationsStatusSchema = z.strictObject({
  channelsEnabled: count, channelsTotal: count, queued: count, failed: count, lastSentAt: TimestampSchema.nullable(),
  lastError: z.string().max(500).nullable(), nextDigestAt: TimestampSchema.nullable(),
});
export const NotificationsSettingsSchema = z.strictObject({ defaultThreshold: SeveritySchema, wafDigest: z.boolean(), loginAnomalies: z.boolean() });
export const NotificationsSettingsPatchSchema = NotificationsSettingsSchema.partial().refine(nonempty, "Provide at least one notifications setting");

export type ChannelKind = z.infer<typeof ChannelKindSchema>;
export type Routing = z.infer<typeof RoutingSchema>;
export type TelegramConfig = z.infer<typeof TelegramConfigSchema>;
export type EmailConfig = z.infer<typeof EmailConfigSchema>;
export type Channel = z.infer<typeof ChannelSchema>;
export type Channels = z.infer<typeof ChannelsSchema>;
export type ChannelInput = z.infer<typeof ChannelInputSchema>;
export type ChannelPatch = z.infer<typeof ChannelPatchSchema>;
export type ChannelTestResult = z.infer<typeof ChannelTestResultSchema>;
export type Event = z.infer<typeof EventSchema>;
export type EventQuery = z.infer<typeof EventQuerySchema>;
export type OutboxStatus = z.infer<typeof OutboxStatusSchema>;
export type OutboxRow = z.infer<typeof OutboxRowSchema>;
export type OutboxQuery = z.infer<typeof OutboxQuerySchema>;
export type NotificationsStatus = z.infer<typeof NotificationsStatusSchema>;
export type NotificationsSettings = z.infer<typeof NotificationsSettingsSchema>;
export type NotificationsSettingsPatch = z.infer<typeof NotificationsSettingsPatchSchema>;
