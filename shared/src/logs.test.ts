import { expect, test } from "bun:test";
import { AccessLogQuerySchema, LogsSettingsSchema, SettingsPatchSchema, LOGS_DEFAULTS } from "./index";

test("access query is strict, parses wire values and enforces kind-specific filters", () => {
  expect(AccessLogQuerySchema.parse({})).toEqual({ kind: "http", limit: 100 });
  expect(AccessLogQuerySchema.parse({ hostId: "12", limit: "500", status: "403", stopped: "false" })).toMatchObject({ hostId: 12, limit: 500, status: 403, stopped: false });
  for (const query of [{ unknown: 1 }, { kind: "stream", stopped: "false" }, { kind: "stream", hostId: 1 }, { streamId: 1 }, { stopped: "0" }, { limit: 501 }, { limit: 0 }, { q: "" }, { cursor: "x".repeat(513) }, { ip: "1.2.3.4/33" }, { hostKind: "proxy" }, { hostId: 1, hostKind: "stream" }]) expect(AccessLogQuerySchema.safeParse(query).success).toBe(false);
  expect(AccessLogQuerySchema.parse({ hostId: "3", hostKind: "redirection" })).toMatchObject({ hostId: 3, hostKind: "redirection" });
});
test("logs settings preserve partial patches and validate bounded retention", () => {
  expect(LogsSettingsSchema.parse(LOGS_DEFAULTS)).toEqual(LOGS_DEFAULTS);
  expect(SettingsPatchSchema.parse({ logs: { enabled: false } })).toEqual({ logs: { enabled: false } });
  for (const logs of [{}, { retentionDays: 91 }, { retentionDays: 0 }, { maxTotalMiB: 63 }, { maxTotalMiB: 10241 }, { unknown: true }]) expect(SettingsPatchSchema.safeParse({ logs }).success).toBe(false);
});
