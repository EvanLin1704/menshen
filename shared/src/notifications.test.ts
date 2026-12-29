import { describe, expect, test } from "bun:test";
import * as c from "./index";
import type { z } from "./index";

const documents = await Bun.file(new URL("../../ai/README.md", import.meta.url)).exists();
const timestamp = "2026-10-30T00:00:00.000Z";
const token = `123456:${"a".repeat(30)}`;
const telegramConfig = { chatId: "-1001234567890", threadId: null };
const recipients = { critical: ["oncall@example.com"], high: [], medium: [], low: [] };
const emailConfig = { host: "smtp.example.com", port: 587, security: "starttls", username: "npc@example.com", from: "npc@example.com", recipients };
const common = { name: "Operations", enabled: true, threshold: "high", digestHour: 8, quietFrom: null, quietTo: null, routing: c.defaultRouting };
const resource = { id: 1, hasSecret: true, lastTestAt: null, lastTestOk: null, createdAt: timestamp, updatedAt: timestamp };
const telegramInput = { ...common, kind: "telegram", config: telegramConfig, secret: token };
const emailInput = { ...common, kind: "email", config: emailConfig, secret: "smtp-password" };
const telegram = { ...common, ...resource, kind: "telegram", config: telegramConfig };
const email = { ...common, ...resource, kind: "email", config: emailConfig };
const event = { id: 1, type: "advisory", severity: "high", key: "advisory:nginx:2026-10-30", title: "Example", body: "Example advisory",
  data: { component: "nginx" }, occurrences: 1, delivery: "immediate", createdAt: timestamp, lastSeenAt: timestamp };
const outbox = { id: 1, channelId: 1, eventId: 1, digestId: null, status: "queued", attempts: 0, nextAttemptAt: null, lastError: null, sentAt: null, createdAt: timestamp };
const status = { channelsEnabled: 1, channelsTotal: 2, queued: 0, failed: 0, lastSentAt: null, lastError: null, nextDigestAt: null };
const testResult = { ok: true, error: null, durationMs: 0, testedAt: timestamp };

const grammars: { name: string; schema: z.ZodType; valid: unknown[]; invalid: unknown[] }[] = [
  { name: "chat ID", schema: c.TelegramConfigSchema.shape.chatId,
    valid: ["0", "1", "-1", "12345678901234567890", "-12345678901234567890"],
    invalid: ["", "-", "+1", "1.0", "1e2", "@channel", "1 2", "1\n", "1\r", "1\t", "１２", "1".repeat(21), `-${"1".repeat(21)}`, 123] },
  { name: "thread ID", schema: c.TelegramConfigSchema.shape.threadId,
    valid: [null, 1, 2147483647], invalid: [0, -1, 1.5, 2147483648, "1"] },
  { name: "bot token on Telegram create", schema: c.ChannelInputSchema,
    valid: [telegramInput, { ...telegramInput, secret: `123456789012:${"_".repeat(64)}` }, { ...telegramInput, secret: `123456:${"Ab09-_".repeat(5)}` }],
    invalid: [undefined, null, "", `12345:${"a".repeat(30)}`, `1234567890123:${"a".repeat(30)}`, `123456:${"a".repeat(29)}`, `123456:${"a".repeat(65)}`, `123456:${"!".repeat(30)}`, `${token}\n`, `${token}\r`, ` ${token}`, 1].map((secret) => ({ ...telegramInput, secret })) },
  { name: "email recipients", schema: c.EmailConfigSchema,
    valid: [emailConfig, { ...emailConfig, recipients: { ...recipients, critical: Array(20).fill("ops@example.com") } },
      { ...emailConfig, recipients: { critical: [], high: [], medium: [], low: ["ops+low@example.com"] } }],
    invalid: [{ critical: [], high: [], medium: [], low: [] }, { ...recipients, critical: Array(21).fill("ops@example.com") },
      { ...recipients, critical: ["Ops <ops@example.com>"] }, { ...recipients, critical: ["ops@example.com\r\nBcc:attacker@example.com"] },
      { ...recipients, high: ["bad"] }, { ...recipients, medium: ["a@b..com"] }, { ...recipients, low: ["a@bücher.example"] }, { ...recipients, urgent: [] },
      { critical: ["ops@example.com"], high: [], medium: [] }].map((recipients) => ({ ...emailConfig, recipients })) },
  { name: "email config", schema: c.EmailConfigSchema,
    valid: [emailConfig, { ...emailConfig, host: "relay", port: 465, security: "tls", username: null }, { ...emailConfig, port: 1 }, { ...emailConfig, port: 65535 }, { ...emailConfig, username: "a".repeat(254) }],
    invalid: [{ host: "https://smtp.example.com" }, { host: "bad host" }, { port: 0 }, { port: 65536 }, { port: 1.5 }, { security: "none" },
      { username: "" }, { username: "a".repeat(255) }, { from: "bad" }, { from: "a@example.com\n" }, { password: "leak" }].map((patch) => ({ ...emailConfig, ...patch })) },
  { name: "routing completeness", schema: c.RoutingSchema,
    valid: [c.defaultRouting, Object.fromEntries(c.EventTypeSchema.options.map((type) => [type, "off"]))],
    invalid: [{}, { ...c.defaultRouting, advisory: undefined }, { ...c.defaultRouting, test: undefined }, { ...c.defaultRouting, extra: "off" }, { ...c.defaultRouting, advisory: "none" }] },
  { name: "quiet hours pair", schema: c.ChannelSchema,
    valid: [telegram, { ...telegram, quietFrom: 0, quietTo: 1439 }, { ...telegram, quietFrom: 1320, quietTo: 420 }, { ...telegram, quietFrom: 0, quietTo: 0 }],
    invalid: [{ quietFrom: 0 }, { quietTo: 10 }, { quietFrom: -1, quietTo: 0 }, { quietFrom: 0, quietTo: 1440 }, { quietFrom: 1.5, quietTo: 5 }, { quietFrom: undefined }].map((patch) => ({ ...telegram, ...patch })) },
];
for (const entry of grammars) {
  describe(entry.name, () => {
    test.each(entry.valid.map((value) => ({ value })))("accepts %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(true));
    test.each(entry.invalid.map((value) => ({ value })))("rejects %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(false));
  });
}

test("event types, routing defaults and delivery/status enums are exact", () => {
  const immediate = ["advisory", "certificate_renewal_failed", "certificate_expiring", "config_apply_failed", "config_rolled_back", "config_drift", "supervisor_restart",
    "login_failed_burst", "login_new_admin_ip", "second_factor_disabled", "integrity_check_failed", "data_update_rolled_back", "host_down", "host_recovered", "test"];
  const digest = ["release_available", "hub_rules_updated", "waf_digest", "source_failed", "source_recovered", "data_update_applied"];
  expect<unknown>(c.EventTypeSchema.options).toEqual([
    "advisory", "release_available", "hub_rules_updated", "certificate_renewal_failed", "certificate_expiring", "config_apply_failed", "config_rolled_back", "config_drift",
    "supervisor_restart", "waf_digest", "login_failed_burst", "login_new_admin_ip", "second_factor_disabled", "integrity_check_failed", "source_failed", "source_recovered",
    "data_update_applied", "data_update_rolled_back", "host_down", "host_recovered", "test",
  ]);
  expect<unknown>(Object.keys(c.defaultRouting).sort()).toEqual([...c.EventTypeSchema.options].sort());
  expect<unknown>(c.RoutingSchema.parse(c.defaultRouting)).toEqual(Object.fromEntries([...immediate.map((type) => [type, "immediate"]), ...digest.map((type) => [type, "digest"])]));
  for (const type of c.EventTypeSchema.options) {
    expect<unknown>(c.EventTypeSchema.safeParse(type).success).toBe(true);
    expect<unknown>(c.RoutingSchema.safeParse({ ...c.defaultRouting, [type]: undefined }).success).toBe(false);
  }
  for (const [schema, options] of [[c.ChannelKindSchema, ["telegram", "email"]], [c.DeliveryModeSchema, ["immediate", "digest", "off"]], [c.OutboxStatusSchema, ["queued", "sent", "failed"]]] as const) {
    expect<unknown>(schema.options).toEqual(options);
    for (const value of options) expect<unknown>(schema.safeParse(value).success).toBe(true);
    expect<unknown>(schema.safeParse("unknown").success).toBe(false);
  }
  expect<unknown>(c.EventTypeSchema.safeParse("backup_failed").success).toBe(false);
});

const resources: { name: string; schema: z.ZodType; value: Record<string, unknown> }[] = [
  { name: "TelegramConfig", schema: c.TelegramConfigSchema, value: telegramConfig }, { name: "EmailConfig", schema: c.EmailConfigSchema, value: emailConfig },
  { name: "TelegramChannel", schema: c.ChannelSchema, value: telegram }, { name: "EmailChannel", schema: c.ChannelSchema, value: email },
  { name: "Channels", schema: c.ChannelsSchema, value: { items: [telegram, email] } }, { name: "ChannelTestResult", schema: c.ChannelTestResultSchema, value: testResult },
  { name: "Event", schema: c.EventSchema, value: event }, { name: "OutboxRow", schema: c.OutboxRowSchema, value: outbox }, { name: "NotificationsStatus", schema: c.NotificationsStatusSchema, value: status },
];
for (const { name, schema, value } of resources) {
  test(`${name} round trips, requires output fields and rejects unknown keys`, () => {
    const wire: unknown = JSON.parse(JSON.stringify(value));
    expect<unknown>(schema.parse(wire)).toEqual(value);
    expect<unknown>(schema.safeParse({ ...value, extra: true }).success).toBe(false);
    for (const key of Object.keys(value)) expect<unknown>(schema.safeParse({ ...value, [key]: undefined }).success).toBe(false);
  });
}

test("channel creates require complete common fields and kind-specific credentials", () => {
  expect<unknown>(c.ChannelInputSchema.parse(telegramInput)).toEqual(telegramInput);
  expect<unknown>(c.ChannelInputSchema.parse(emailInput)).toEqual(emailInput);
  const unauthenticated = { ...emailInput, config: { ...emailConfig, username: null }, secret: undefined };
  expect<unknown>(c.ChannelInputSchema.safeParse(unauthenticated).success).toBe(true);
  for (const input of [telegramInput, emailInput]) {
    for (const key of Object.keys(input)) expect<unknown>(c.ChannelInputSchema.safeParse({ ...input, [key]: undefined }).success).toBe(false);
    for (const key of Object.keys(resource)) expect<unknown>(c.ChannelInputSchema.safeParse({ ...input, [key]: 1 }).success).toBe(false);
    for (const patch of [{ secret: null }, { secret: "" }, { secret: "a".repeat(1025) }, { digestHour: -1 }, { digestHour: 24 }, { threshold: "urgent" }, { enabled: "true" }, { routing: {} }, { quietFrom: 1 }]) {
      expect<unknown>(c.ChannelInputSchema.safeParse({ ...input, ...patch }).success).toBe(false);
    }
  }
  for (const config of [emailConfig, { ...telegramConfig, from: "a@example.com" }]) expect<unknown>(c.ChannelInputSchema.safeParse({ ...telegramInput, config }).success).toBe(false);
  expect<unknown>(c.ChannelInputSchema.safeParse({ ...emailInput, secret: "x".repeat(1024) }).success).toBe(true);
  expect<unknown>(c.ChannelSchema.safeParse({ ...email, config: telegramConfig }).success).toBe(false);
  expect<unknown>(c.ChannelSchema.safeParse({ ...telegram, config: emailConfig }).success).toBe(false);
  for (const key of ["secret", "secretEnc", "botToken", "password"]) expect<unknown>(c.ChannelSchema.safeParse({ ...telegram, [key]: token }).success).toBe(false);
  expect<unknown>(c.ChannelsSchema.safeParse({ items: Array(50).fill(telegram) }).success).toBe(true);
  expect<unknown>(c.ChannelsSchema.safeParse({ items: Array(51).fill(telegram) }).success).toBe(false);
});

test("channel patches are nonempty, immutable in kind, paired, and write-only", () => {
  for (const patch of [{ name: "Renamed" }, { enabled: false }, { secret: token }, { secret: null }, { secret: "x".repeat(1024) },
    { config: telegramConfig }, { config: emailConfig }, { routing: c.defaultRouting }, { quietFrom: null, quietTo: null }, { quietFrom: 1320, quietTo: 420 }]) {
    expect<unknown>(c.ChannelPatchSchema.parse(patch)).toEqual(patch);
  }
  expect<unknown>(c.ChannelPatchSchema.parse({ enabled: false })).toEqual({ enabled: false });
  for (const patch of [{}, { name: undefined }, { secret: undefined }, { kind: "telegram" }, { kind: "email", name: "x" }, { id: 1 }, { hasSecret: true }, { lastTestOk: true },
    { secret: "" }, { secret: "x".repeat(1025) }, { quietFrom: 1 }, { quietFrom: null }, { quietTo: 1 }, { quietFrom: 1, quietTo: null }, { routing: {} }, { config: { chatId: "123" } }]) {
    expect<unknown>(c.ChannelPatchSchema.safeParse(patch).success).toBe(false);
  }
  const patch = c.ChannelPatchSchema.parse({ config: emailConfig });
  expect<unknown>(c.ChannelSchema.safeParse({ ...telegram, ...patch }).success).toBe(false);
});

test("event JSON data cap counts serialized characters, including escaping and property names", () => {
  for (const data of [{}, { x: "a".repeat(16376) }, { ["k".repeat(64)]: { nested: [true, null, 1] } }, { x: "中".repeat(16376) }]) {
    expect<unknown>(c.EventSchema.safeParse({ ...event, data }).success).toBe(true);
  }
  expect<unknown>(JSON.stringify({ x: "a".repeat(16376) })).toHaveLength(16384);
  const cycle: Record<string, unknown> = {}; cycle.self = cycle;
  for (const data of [{ x: "a".repeat(16377) }, { x: "\n".repeat(8190) }, { ["k".repeat(65)]: true }, { x: 1n }, { x: cycle },
    Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`k${i}`, true]))]) expect<unknown>(c.EventSchema.safeParse({ ...event, data }).success).toBe(false);
  for (const patch of [{ occurrences: 0 }, { occurrences: 1.5 }, { delivery: "none" }, { title: "x".repeat(201) }, { key: "x".repeat(201) }, { body: "x".repeat(4001) }]) {
    expect<unknown>(c.EventSchema.safeParse({ ...event, ...patch }).success).toBe(false);
  }
  expect<unknown>(c.EventSchema.safeParse({ ...event, title: "x".repeat(200), key: "x".repeat(200), body: "x".repeat(4000) }).success).toBe(true);
});

test("outbox/status/test-result counts, errors and references are bounded metadata", () => {
  expect<unknown>(c.OutboxRowSchema.safeParse({ ...outbox, eventId: null, digestId: 2, status: "sent", sentAt: timestamp }).success).toBe(true);
  for (const patch of [{ attempts: -1 }, { attempts: 0.5 }, { attempts: Number.MAX_SAFE_INTEGER + 1 }, { channelId: 0 }, { eventId: -1 }, { lastError: "x".repeat(501) }, { payload: "secret" }, { dedupeKey: "internal" }]) {
    expect<unknown>(c.OutboxRowSchema.safeParse({ ...outbox, ...patch }).success).toBe(false);
  }
  for (const key of ["channelsEnabled", "channelsTotal", "queued", "failed"]) {
    for (const value of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1]) expect<unknown>(c.NotificationsStatusSchema.safeParse({ ...status, [key]: value }).success).toBe(false);
  }
  expect<unknown>(c.NotificationsStatusSchema.safeParse({ ...status, lastError: "x".repeat(501) }).success).toBe(false);
  expect<unknown>(c.ChannelTestResultSchema.safeParse({ ...testResult, ok: false, error: "Delivery failed", durationMs: 20000 }).success).toBe(true);
  for (const patch of [{ durationMs: -1 }, { durationMs: 0.5 }, { error: "x".repeat(501) }, { testedAt: "today" }]) expect<unknown>(c.ChannelTestResultSchema.safeParse({ ...testResult, ...patch }).success).toBe(false);
});

test("event and outbox queries/pages validate filters, pagination and time order", () => {
  expect<unknown>(c.EventQuerySchema.parse({})).toEqual({ page: 1, perPage: 50 });
  expect<unknown>(c.EventQuerySchema.parse({ type: "test", severity: "low", from: timestamp, to: timestamp })).toEqual({ page: 1, perPage: 50, type: "test", severity: "low", from: timestamp, to: timestamp });
  for (const query of [{ type: "unknown" }, { severity: "urgent" }, { from: "today" }, { from: "2026-10-31T00:00:00Z", to: timestamp }, { perPage: 201 }, { channelId: 1 }]) expect<unknown>(c.EventQuerySchema.safeParse(query).success).toBe(false);
  expect<unknown>(c.OutboxQuerySchema.parse({ status: "failed", channelId: "2" })).toEqual({ page: 1, perPage: 50, status: "failed", channelId: 2 });
  for (const query of [{ status: "unknown" }, { channelId: 0 }, { channelId: "bad" }, { channelId: 1.5 }, { perPage: 201 }, { payload: "x" }]) expect<unknown>(c.OutboxQuerySchema.safeParse(query).success).toBe(false);
  for (const [schema, value] of [[c.EventPageSchema, event], [c.OutboxPageSchema, outbox]] as const) {
    const page = { items: [value], page: 1, perPage: 1, total: 1 };
    expect<unknown>(schema.parse(page)).toEqual(page);
    expect<unknown>(schema.safeParse({ ...page, items: [value, value] }).success).toBe(false);
  }
});

test("all P3 audit mutations are exported through the existing enum", () => {
  for (const action of ["updates.advisory.update", "updates.check", "notifications.channels.create", "notifications.channels.update", "notifications.channels.delete", "notifications.channels.test", "notifications.outbox.retry"]) {
    expect<unknown>(c.SecurityAuditActionSchema.safeParse(action).success).toBe(true);
  }
  expect<unknown>(c.SecurityAuditActionSchema.safeParse("notifications.secret.read").success).toBe(false);
});

test.skipIf(!documents)("every P3 documentation example round trips through its exported schema", async () => {
  const document = await Bun.file(new URL("../../ai/api/P3.md", import.meta.url)).text();
  const examples = [...document.matchAll(/### ([^\n]+) — (ChannelSchema|EventSchema)\n\n```json\n([\s\S]*?)\n```/g)];
  expect<unknown>(examples.map((match) => match[1])).toEqual(["Telegram channel", "Email channel", "Advisory event"]);
  expect<unknown>([...document.matchAll(/```json\n/g)]).toHaveLength(examples.length);
  for (const match of examples) {
    const schema = match[2] === "ChannelSchema" ? c.ChannelSchema : c.EventSchema;
    const payload: unknown = JSON.parse(match[3] ?? "");
    expect<unknown>(schema.parse(payload)).toEqual(payload);
    const wire: unknown = JSON.parse(JSON.stringify(schema.parse(payload)));
    expect<unknown>(schema.parse(wire)).toEqual(payload);
  }
});

test.skipIf(!documents)("the P3 route table names only exported schemas and covers the design routes", async () => {
  const document = await Bun.file(new URL("../../ai/api/P3.md", import.meta.url)).text();
  const rows = document.split("\n").filter((line) => /^\| (GET|POST|PATCH|DELETE) \|/.test(line));
  expect<unknown>(rows.map((line) => line.split("|").slice(1, 3).map((cell) => cell.trim()).join(" "))).toEqual([
    "GET `/updates/inventory`", "GET `/updates/releases`", "GET `/updates/advisories`", "PATCH `/updates/advisories/:id`", "GET `/updates/sources`", "POST `/updates/check`",
    "GET `/settings`", "PATCH `/settings`", "GET `/notifications/channels`", "POST `/notifications/channels`", "GET `/notifications/channels/:id`",
    "PATCH `/notifications/channels/:id`", "DELETE `/notifications/channels/:id`", "POST `/notifications/channels/:id/test`", "GET `/notifications/events`",
    "GET `/notifications/outbox`", "POST `/notifications/outbox/:id/retry`", "GET `/notifications/status`",
  ]);
  const exports = new Set(Object.keys(c));
  for (const row of rows) for (const match of row.matchAll(/`(\w+Schema)`/g)) expect<unknown>(exports.has(match[1] ?? "")).toBe(true);
});
