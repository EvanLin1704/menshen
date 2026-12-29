import { describe, expect, test } from "bun:test";
import * as c from "./index";
import type { z } from "./index";

const timestamp = "2026-10-30T00:00:00.000Z";
const item = { component: "nginx", label: "nginx", newer: false, version: "1.30.6", kind: "image", latestVersion: null, releaseUrl: null,
  advisories: { critical: 0, high: 1, medium: 0, low: 0 }, sources: ["nginx_advisories"], sourceStatus: "ok" };
const release = { id: 1, component: "nginx", version: "1.30.7", publishedAt: null, url: null, isNewer: true, seenAt: timestamp, notifiedAt: null };
const advisory = { id: "CVE-2026-12345", component: "nginx", source: "nginx_advisories", severity: "high", cvss: 7.5,
  summary: "Example advisory", url: null, affected: "<1.30.7", fixedVersion: "1.30.7", publishedAt: null,
  seenAt: timestamp, status: "open", ignoredUntil: null, note: "" };
const source = { name: "nginx", kind: "nginx_advisories", url: "https://nginx.org/en/security_advisories.html",
  etag: null, lastModified: null, lastCheckedAt: null, nextCheckAt: null, lastStatus: "never", lastError: null, consecutiveFailures: 0 };
const result = { startedAt: timestamp, finishedAt: timestamp, results: [{ name: "nginx", status: "ok", releases: 1, advisories: 0, error: null }] };
const updates = { checkEveryHours: 6, githubToken: false, nvdApiKey: false, manifestUrl: null,
  autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: true }, hubHour: 4 };
const notifications = { defaultThreshold: "high", wafDigest: true, loginAnomalies: true };

const grammars: { name: string; schema: z.ZodType; valid: unknown[]; invalid: unknown[] }[] = [
  { name: "component", schema: c.ComponentNameSchema, valid: ["nginx", "0", "lua-resty.core", "a".repeat(64)],
    invalid: ["", "a".repeat(65), "Nginx", "-nginx", ".a", "a_b", "a/b", "nginx\n", "nginx\r", "a b", "中文", 1] },
  { name: "version", schema: c.VersionTextSchema, valid: ["1.30.6", "bun-v1.4.2", "pcre2-10.49", "~!{}[]", "x".repeat(64)],
    invalid: ["", "x".repeat(65), "a b", " v1", "v1\t", "v1\n", "v1\r", "a\0", "a\x7f", "é", 1] },
  { name: "advisory ID", schema: c.AdvisoryIdSchema,
    valid: ["CVE-2026-1234", "CVE-2026-1234567", "GHSA-2345-cfgh-jmpq", "GHSA-rvwx-6789-cfgh", "GO-2026-1234", "RUSTSEC-2026-0001", "PYSEC-2026-a.b-1", `A${"B".repeat(15)}-2026-${"c".repeat(26)}`,
      "CVE-2026-x", "GHSA-0000-abcd-1111", "GHSA-2345-CFGH-jmpq"],
    invalid: ["", "cve-2026-1234", "CVE-26-1234", "GHSA-000-abcd-1111", "GHSA-23ab-CFGH-jmpq", "GHSA-2345-cfgh-jmpq\n", "A-2026-x", "ABCDEFGHIJKLMNOPQ-2026-x", "GO-2026-", "GO-2026-a_b", "GO-2026-a/b", "GO-2026-a b", "CVE-2026-1234\n", "CVE-2026-1234\r", `GO-2026-${"a".repeat(33)}`, `ABCD-2026-${"a".repeat(32)}xxx`, 1] },
  { name: "manifest URL", schema: c.ManifestUrlSchema,
    valid: ["https://example.com", "https://example.com:443/releases.json?channel=stable", "https://xn--bcher-kva.example/releases.json", `https://example.com/${"a".repeat(511)}`],
    invalid: ["http://example.com/a", "ftp://example.com/a", "https://127.0.0.1/a", "https://192.0.2.1/a", "https://[::1]/a", "https://[::ffff:192.0.2.1]/a", "https://2130706433/a", "https://0177.0.0.1/a", "https://0x7f000001/a", "https://user@example.com/a", "https://user:pass@example.com/a", "https://@example.com/a", "https://example.com:80/a", "https://example.com:444/a", "https://example.com:0443/a", "https://example.com:/a", "https://EXAMPLE.com/a", "https://example.com./a", "https://bücher.example/a", "https://example.com/a#x", "https://example.com/a\n", "https://example.com\\a", "https://%65xample.com/a", `https://example.com/${"a".repeat(512)}`, `https://example.com/${"a/../".repeat(110)}`, `https://example.com/${"é".repeat(100)}`, `https://example.com/?q=${"a".repeat(2048)}`] },
  { name: "advisory summary", schema: c.AdvisorySchema.shape.summary,
    valid: ["", "安全性公告", "x".repeat(500)], invalid: ["x".repeat(501), "a\n", "a\r", "a\0", "a\x7f", "a\u202e", "\ud800"] },
];
for (const entry of grammars) {
  describe(entry.name, () => {
    test.each(entry.valid.map((value) => ({ value })))("accepts %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(true));
    test.each(entry.invalid.map((value) => ({ value })))("rejects %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(false));
  });
}

test("intel enums have exactly the specified alternatives", () => {
  for (const [schema, options] of [
    [c.SeveritySchema, ["critical", "high", "medium", "low"]],
    [c.IntelSourceKindSchema, ["github_releases", "github_tags", "nginx_advisories", "openssl_secjson", "osv", "nvd", "crowdsec_hub", "dbip", "cloudflare", "manifest", "alpine_apkindex"]],
    [c.AdvisoryStatusSchema, ["open", "fixed_in_image", "ignored", "not_affected"]],
  ] as const) {
    expect<unknown>(schema.options).toEqual(options);
    for (const option of options) expect<unknown>(schema.safeParse(option).success).toBe(true);
    for (const option of ["", "unknown", "HIGH", null, 1]) expect<unknown>(schema.safeParse(option).success).toBe(false);
  }
});

const resources: { name: string; schema: z.ZodType; value: Record<string, unknown> }[] = [
  { name: "InventoryItem", schema: c.InventoryItemSchema, value: item },
  { name: "Inventory", schema: c.InventorySchema, value: { items: [item], generatedAt: timestamp } },
  { name: "Release", schema: c.ReleaseSchema, value: release },
  { name: "Advisory", schema: c.AdvisorySchema, value: advisory },
  { name: "IntelSource", schema: c.IntelSourceSchema, value: source },
  { name: "IntelSources", schema: c.IntelSourcesSchema, value: { items: [source], running: false } },
  { name: "CheckResult", schema: c.CheckResultSchema, value: result },
  { name: "UpdatesSettings", schema: c.UpdatesSettingsSchema, value: updates },
  { name: "NotificationsSettings", schema: c.NotificationsSettingsSchema, value: notifications },
];
for (const { name, schema, value } of resources) {
  test(`${name} round trips, requires every output field and rejects unknown keys`, () => {
    const wire: unknown = JSON.parse(JSON.stringify(value));
    expect<unknown>(schema.parse(wire)).toEqual(value);
    expect<unknown>(schema.safeParse({ ...value, unknown: true }).success).toBe(false);
    for (const key of Object.keys(value)) expect<unknown>(schema.safeParse({ ...value, [key]: undefined }).success).toBe(false);
  });
}

test("inventory nested objects, enums, counters and list caps are bounded", () => {
  for (const kind of ["image", "runtime", "hub", "data"]) expect<unknown>(c.InventoryItemSchema.safeParse({ ...item, kind }).success).toBe(true);
  for (const sourceStatus of ["ok", "stale", "failed", "none"]) expect<unknown>(c.InventoryItemSchema.safeParse({ ...item, sourceStatus }).success).toBe(true);
  expect<unknown>(c.InventoryItemSchema.safeParse({ ...item, advisories: { ...item.advisories, critical: 100000 }, sources: c.IntelSourceKindSchema.options }).success).toBe(true);
  for (const patch of [{ kind: "package" }, { sourceStatus: "unknown" }, { latestVersion: "bad version" }, { releaseUrl: "javascript:alert(1)" },
    { advisories: { ...item.advisories, unknown: 0 } }, ...[-1, 0.5, 100001].map((high) => ({ advisories: { ...item.advisories, high } })),
    { sources: Array(17).fill("nvd") }, { sources: ["custom"] }]) expect<unknown>(c.InventoryItemSchema.safeParse({ ...item, ...patch }).success).toBe(false);
  for (const [schema, value, max] of [
    [c.InventorySchema, item, 500], [c.IntelSourcesSchema, source, 100],
  ] as const) {
    const extra = { generatedAt: timestamp, running: false };
    const base = schema === c.InventorySchema ? { generatedAt: extra.generatedAt } : { running: extra.running };
    expect<unknown>(schema.safeParse({ ...base, items: Array.from({ length: max }, () => value) }).success).toBe(true);
    expect<unknown>(schema.safeParse({ ...base, items: Array.from({ length: max + 1 }, () => value) }).success).toBe(false);
  }
});

test("advisory text/CVSS bounds and client status restrictions", () => {
  for (const cvss of [0, 10, null]) expect<unknown>(c.AdvisorySchema.safeParse({ ...advisory, cvss }).success).toBe(true);
  for (const patch of [{ cvss: -1 }, { cvss: 10.1 }, { cvss: NaN }, { affected: "x".repeat(201) }, { note: "x".repeat(501) }, { fixedVersion: "a b" }]) {
    expect<unknown>(c.AdvisorySchema.safeParse({ ...advisory, ...patch }).success).toBe(false);
  }
  for (const patch of [{ status: "ignored", ignoredUntil: timestamp, note: "Investigating" }, { status: "open" }, { ignoredUntil: null }, { note: "" }, { note: "x".repeat(500) }]) {
    expect<unknown>(c.AdvisoryUpdateSchema.parse(patch)).toEqual(patch);
  }
  for (const patch of [{}, { note: undefined }, { status: "fixed_in_image" }, { id: "CVE-2026-1234" }, { note: "x".repeat(501) }, { ignoredUntil: "tomorrow" }]) {
    expect<unknown>(c.AdvisoryUpdateSchema.safeParse(patch).success).toBe(false);
  }
});

test("source and check request/result bounds and statuses", () => {
  for (const lastStatus of ["never", "ok", "not_modified", "failed"]) expect<unknown>(c.IntelSourceSchema.safeParse({ ...source, lastStatus }).success).toBe(true);
  for (const patch of [{ name: "" }, { name: "x".repeat(65) }, { etag: "x".repeat(201) }, { lastModified: "x".repeat(65) }, { lastError: "x".repeat(501) },
    { consecutiveFailures: -1 }, { consecutiveFailures: 0.5 }, { consecutiveFailures: Number.MAX_SAFE_INTEGER + 1 }, { lastStatus: "skipped" }, { lastCheckedAt: "today" }]) {
    expect<unknown>(c.IntelSourceSchema.safeParse({ ...source, ...patch }).success).toBe(false);
  }
  for (const request of [{}, { source: "nginx" }, { source: "x".repeat(64) }]) expect<unknown>(c.CheckRequestSchema.parse(request)).toEqual(request);
  for (const request of [{ source: "" }, { source: null }, { source: "x".repeat(65) }, { all: true }]) expect<unknown>(c.CheckRequestSchema.safeParse(request).success).toBe(false);
  const row = result.results[0];
  for (const status of ["ok", "not_modified", "failed", "skipped"]) expect<unknown>(c.CheckResultSchema.safeParse({ ...result, results: [{ ...row, status }] }).success).toBe(true);
  expect<unknown>(c.CheckResultSchema.safeParse({ ...result, results: Array(100).fill(row) }).success).toBe(true);
  for (const results of [Array(101).fill(row), [{ ...row, name: "" }], [{ ...row, status: "never" }], [{ ...row, releases: -1 }], [{ ...row, advisories: 0.5 }], [{ ...row, error: "x".repeat(501) }], [{ ...row, extra: true }]]) {
    expect<unknown>(c.CheckResultSchema.safeParse({ ...result, results }).success).toBe(false);
  }
});

test("queries preserve pagination, filters and the specified boolean coercion", () => {
  expect<unknown>(c.ReleaseQuerySchema.parse({})).toEqual({ page: 1, perPage: 50 });
  expect<unknown>(c.ReleaseQuerySchema.parse({ page: "2", perPage: "20", component: "nginx", newerOnly: "true" })).toEqual({ page: 2, perPage: 20, component: "nginx", newerOnly: true });
  expect<unknown>(c.ReleaseQuerySchema.parse({ newerOnly: "false" }).newerOnly).toBe(true);
  expect<unknown>(c.ReleaseQuerySchema.parse({ newerOnly: false }).newerOnly).toBe(false);
  expect<unknown>(c.AdvisoryQuerySchema.parse({ severity: "critical", status: "ignored" })).toEqual({ page: 1, perPage: 50, severity: "critical", status: "ignored" });
  for (const [schema, value] of [[c.ReleasePageSchema, release], [c.AdvisoryPageSchema, advisory]] as const) {
    const page = { items: [value], page: 1, perPage: 1, total: 1 };
    expect<unknown>(schema.parse(page)).toEqual(page);
    expect<unknown>(schema.safeParse({ ...page, items: [value, value] }).success).toBe(false);
  }
  for (const query of [{ page: 0 }, { perPage: 201 }, { component: "Bad" }, { unknown: "x" }]) {
    expect<unknown>(c.ReleaseQuerySchema.safeParse(query).success).toBe(false);
    expect<unknown>(c.AdvisoryQuerySchema.safeParse(query).success).toBe(false);
  }
  expect<unknown>(c.AdvisoryQuerySchema.safeParse({ severity: "urgent" }).success).toBe(false);
});

test("settings patches keep omission/null/replacement distinct and never echo write-only keys", () => {
  for (const [key, minimum, maximum] of [["githubTokenValue", 20, 255], ["nvdApiKeyValue", 16, 128]] as const) {
    for (const value of ["x".repeat(minimum), "x".repeat(maximum), null]) {
      const patch = { [key]: value };
      expect<unknown>(c.UpdatesSettingsPatchSchema.parse(patch)).toEqual(patch);
      expect<unknown>(c.SettingsPatchSchema.parse({ updates: patch })).toEqual({ updates: patch });
      expect<unknown>(c.UpdatesSettingsSchema.safeParse({ ...updates, ...patch }).success).toBe(false);
    }
    for (const value of ["", "x".repeat(minimum - 1), "x".repeat(maximum + 1), 1]) expect<unknown>(c.UpdatesSettingsPatchSchema.safeParse({ [key]: value }).success).toBe(false);
  }
  for (const patch of [{ checkEveryHours: 1 }, { checkEveryHours: 24 }, { githubToken: true }, { nvdApiKey: false }, { manifestUrl: null },
    { manifestUrl: "https://example.com/a" }, { autoApply: updates.autoApply }, { hubHour: 0 }, { hubHour: 23 }]) expect<unknown>(c.UpdatesSettingsPatchSchema.parse(patch)).toEqual(patch);
  for (const patch of [{}, { hubHour: undefined }, { checkEveryHours: 0 }, { checkEveryHours: 25 }, { checkEveryHours: 1.5 }, { hubHour: -1 }, { hubHour: 24 },
    { autoApply: { hubRules: true } }, { autoApply: { ...updates.autoApply, extra: true } }, { githubTokenEnc: "sealed" }, { nvdApiKeyEnc: "sealed" }]) expect<unknown>(c.UpdatesSettingsPatchSchema.safeParse(patch).success).toBe(false);
  for (const patch of [{ defaultThreshold: "low" }, { wafDigest: false }, { loginAnomalies: false }]) {
    expect<unknown>(c.NotificationsSettingsPatchSchema.parse(patch)).toEqual(patch);
    expect<unknown>(c.SettingsPatchSchema.parse({ notifications: patch })).toEqual({ notifications: patch });
  }
  for (const patch of [{}, { wafDigest: undefined }, { defaultThreshold: "urgent" }, { enabled: true }]) expect<unknown>(c.NotificationsSettingsPatchSchema.safeParse(patch).success).toBe(false);
  for (const patch of [{ updates: {} }, { notifications: {} }, { updates: { manifestUrl: "http://example.com" } }]) expect<unknown>(c.SettingsPatchSchema.safeParse(patch).success).toBe(false);
  expect<unknown>(c.UpdatesSettingsPatchSchema.parse({ hubHour: 4 })).toEqual({ hubHour: 4 });
  expect<unknown>(c.NotificationsSettingsPatchSchema.parse({ wafDigest: false })).toEqual({ wafDigest: false });
});

test("manifest refinement is reusable without performing DNS", () => {
  expect<unknown>(c.isManifestUrl("https://example.com:443/releases.json")).toBe(true);
  expect<unknown>(c.isManifestUrl("invalid")).toBe(false);
  expect<unknown>(c.isManifestUrl("http://example.com")).toBe(false);
  expect<unknown>(c.isManifestUrl("https://127.0.0.1")).toBe(false);
  expect<unknown>(c.ManifestUrlSchema.safeParse("https://localhost/releases.json").success).toBe(true);
});
