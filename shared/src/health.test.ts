import { expect, test } from "bun:test";
import { HealthCheckPath } from "./health";
import { ProxyHostInputSchema, ProxyHostSchema, StreamInputSchema } from "./hosts";
import { durationText, healthErrorText, languages } from "./i18n";
import { HealthErrorSchema } from "./health";

const proxy = { domainNames: ["example.test"], forwardScheme: "http", forwardHost: "127.0.0.1", forwardPort: 8088, certificateId: null, sslForced: false, http3: false,
  hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] };
const stream = { incomingPort: 19022, forwardingHost: "localhost", forwardingPort: 22, tcpForwarding: true, udpForwarding: true, enabled: true };

test("health checks are off by default on inputs and required on outputs", () => {
  const parsed = ProxyHostInputSchema.parse(proxy);
  expect([parsed.healthCheck, parsed.healthCheckPath]).toEqual([false, "/"]);
  const record = { ...parsed, id: 1, ownerUserId: 1, createdAt: "2026-12-25T00:00:00Z", updatedAt: "2026-12-25T00:00:00Z" };
  expect(ProxyHostSchema.safeParse(record).success).toBe(true);
  for (const field of ["healthCheck", "healthCheckPath"]) expect(ProxyHostSchema.safeParse({ ...record, [field]: undefined }).success).toBe(false);
  expect(StreamInputSchema.parse(stream).healthCheck).toBe(false);
});

test("the check path is a request path with an optional query and nothing that could change the target", () => {
  for (const path of ["/", "/healthz", "/api/health?full=1&x=a%20b", "//double", "/~user/(x)"]) expect(HealthCheckPath.safeParse(path).success).toBe(true);
  for (const path of ["", "healthz", "http://evil.test/", "@evil.test/", ":81/", "/a b", "/a#b", "/a\\b", "/a\nHost: x", "/a\r\n", "/é", '/"', `/${"a".repeat(512)}`]) {
    expect([path, HealthCheckPath.safeParse(path).success]).toEqual([path, false]);
  }
});

test("a stream health check needs TCP", () => {
  expect(StreamInputSchema.safeParse({ ...stream, healthCheck: true }).success).toBe(true);
  expect(StreamInputSchema.safeParse({ ...stream, healthCheck: true, tcpForwarding: false }).success).toBe(false);
  expect(StreamInputSchema.safeParse({ ...stream, tcpForwarding: false }).success).toBe(true);
});

test("outage durations and reasons read naturally in every language", () => {
  expect([20, 60, 754, 3600, 5460, 90000].map((seconds) => durationText(seconds, "zh-TW"))).toEqual(["不到 1 分鐘", "1 分鐘", "12 分鐘", "1 小時 0 分鐘", "1 小時 31 分鐘", "1 天 1 小時"]);
  expect([20, 754, 5460, 90000].map((seconds) => durationText(seconds, "en"))).toEqual(["less than 1 minute", "12 min", "1 h 31 min", "1 d 1 h"]);
  expect([20, 60, 754, 3600, 5460, 90000].map((seconds) => durationText(seconds, "ja"))).toEqual(["1 分未満", "1 分", "12 分", "1 時間 0 分", "1 時間 31 分", "1 日 1 時間"]);
  expect([healthErrorText("http_status", 502, "zh-TW"), healthErrorText("http_status", 502, "en"), healthErrorText("timeout", null, "zh-TW")]).toEqual(["回應 HTTP 502", "answered HTTP 502", "10 秒內沒有回應"]);
  expect([healthErrorText("http_status", 502, "ja"), healthErrorText("http_status", null, "ja"), healthErrorText("timeout", null, "ja")]).toEqual(["HTTP 502 が返されました", "サーバーエラーが返されました", "10 秒以内に応答がありませんでした"]);
  for (const error of HealthErrorSchema.options) expect(new Set(languages.map((lang) => healthErrorText(error, null, lang))).size).toBe(languages.length);
});
