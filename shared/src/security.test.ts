import { describe, expect, test } from "bun:test";
import * as c from "./index";
import type { z } from "./index";

const timestamp = "2026-10-30T00:00:00.000Z";
const metadata = { id: 1, ownerUserId: 1, createdAt: timestamp, updatedAt: timestamp };
const baseDefaults = { wafMode: "off", headerPreset: "basic", customCsp: "", hstsPreload: false, geoMode: "off", geoCountries: [] };
const proxyDefaults = { ...baseDefaults, wafRemediation: "ban", wafBodyInspection: true, wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null, rateLimitPreset: "off", forwardAuthUrl: null, clientCaCertificateId: null, proxyProtocolOut: false, healthCheck: false, healthCheckPath: "/" };
const tls = { certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false };
const legacyProxy = {
  domainNames: ["legacy.test"], forwardScheme: "http", forwardHost: "upstream", forwardPort: 80, ...tls,
  allowWebsocketUpgrade: false, blockExploits: false, cachingEnabled: false, accessListId: null,
  advancedConfig: "", enabled: true, locations: [],
};
const legacyRedirect = { domainNames: ["legacy.test"], forwardScheme: "auto", forwardDomainName: "target.test", forwardHttpCode: 301, preservePath: true, ...tls, blockExploits: false, advancedConfig: "", enabled: true };
const legacyDead = { domainNames: ["legacy.test"], ...tls, advancedConfig: "", enabled: true };
const adminHost = { enabled: false, domainName: null, certificateId: null, allowCidrs: [], clientCaCertificateId: null, http3: false };
const security = {
  paranoiaLevel: 1, appsecFailureAction: "passthrough", appsecBodyLimitBytes: 1048576, captcha: null,
  communityBlocklist: false, proxyProtocolIn: false, privacyLogging: false, passkeyLogin: true,
  trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null }, adminHost,
  geoip: { enabled: false, source: "dbip-lite", edition: null, updatedAt: null },
  hub: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null },
};

const grammars: { name: string; schema: z.ZodType; valid: unknown[]; invalid: unknown[] }[] = [
  { name: "CustomCsp", schema: c.CustomCsp, valid: ["", "default-src https:; img-src data:", "x".repeat(4096), "\\$;{}#"],
    invalid: ["default-src 'self'", 'default-src "self"', "a\r\nX-Injected: yes", "a\n", "a\r", "a\t", "a\0", "a\x1f", "a\x7f", "é", "x".repeat(4097)] },
  { name: "CountryCode", schema: c.CountryCode, valid: ["TW", "US", "GB", "AX", "BQ"], invalid: ["tw", "ZZ", "UK", "XK", "EU", "USA", "T", "", "TW\n", "ＴＷ", 1] },
  { name: "CountryCodes", schema: c.CountryCodes, valid: [[], ["TW", "US"], c.CountryCode.options], invalid: [["TW", "TW"], ["tw"], Array(251).fill("US"), "TW"] },
  { name: "RuleId", schema: c.RuleId, valid: ["1", "942100", "9999999"], invalid: [1, "0", "01", "10000000", "1.5", "-1", "1e2", "1\n", "1;", ""] },
  { name: "RuleName", schema: c.RuleName, valid: ["a/b", "crowdsecurity/vpatch-env-access", "crowdsecurity/vpatch-CVE-2021-44228", "a-1/b_2.3-4", `a/${"b".repeat(198)}`],
    invalid: ["a/b c", "/a", "a/", "a/b/c", "a/b;", "a/b\n", "a/b\r", "a/b'", "a/b\"", "a/$x", "a/\\b", "a/中文", `a/${"b".repeat(199)}`] },
  { name: "DecisionDuration", schema: c.DecisionDuration, valid: ["1s", "01m", "2592000s", "43200m", "720h", "30d", "000000000000001s"],
    invalid: ["0s", "000d", "2592001s", "43201m", "721h", "31d", "1w", "1S", "1h30m", "1.5h", "-1h", "1e2s", "1s\n", "1s\r", " 1s", "1s ", "999999999999999d", "0000000000000001s", 30] },
  { name: "SecurityNote", schema: c.SecurityNote, valid: ["", "Investigate scanner", "說明", "x".repeat(200)], invalid: ["x".repeat(201), "a\n", "a\0", "a\x7f", "a\u202e", "\ud800"] },
  { name: "AllowlistName", schema: c.AllowlistName, valid: ["npc-private", "office_1", "a".repeat(100)], invalid: ["", "a".repeat(101), "A", "-a", "../a", "a/b", "a b", "a\n", "a;", "中文"] },
  { name: "HttpMethod", schema: c.HttpMethod, valid: ["GET", "post", "M-SEARCH", "X".repeat(32)], invalid: ["", "X".repeat(33), "GET\n", "GET /", "GET:", "中文"] },
];
for (const entry of grammars) {
  describe(entry.name, () => {
    test("has human-readable grammar documentation", () => expect<unknown>(entry.schema.description).toBeTruthy());
    test.each(entry.valid.map((value) => ({ value })))("accepts %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(true));
    test.each(entry.invalid.map((value) => ({ value })))("rejects %j", ({ value }) => expect<unknown>(entry.schema.safeParse(value).success).toBe(false));
  });
}
test("country list contains precisely 249 unique assigned codes", () => {
  expect<unknown>(c.CountryCode.options).toHaveLength(249);
  expect<unknown>(new Set(c.CountryCode.options).size).toBe(249);
});
test("security enums accept exactly their documented alternatives", () => {
  for (const [schema, values] of [
    [c.WafModeSchema, ["off", "detect", "block"]], [c.WafRemediationSchema, ["ban", "captcha"]],
    [c.RateLimitPresetSchema, ["off", "relaxed", "standard", "strict"]], [c.HeaderPresetSchema, ["basic", "strict", "custom"]],
    [c.GeoModeSchema, ["off", "allow", "deny"]],
  ] as const) {
    for (const value of values) expect<unknown>(schema.parse(value)).toBe(value);
    for (const value of ["other", "OFF", "off\n", null, 0]) expect<unknown>(schema.safeParse(value).success).toBe(false);
  }
});

test("exclusions are strict discriminated variants with string IDs and bounded notes", () => {
  for (const input of [{ kind: "rule_id", value: "942100" }, { kind: "rule_name", value: "crowdsecurity/vpatch-env-access" }, { kind: "path", value: "/wp-json/" }]) {
    const parsed = c.WafExclusionInputSchema.parse(input);
    expect<unknown>(parsed).toEqual({ ...input, note: "" });
    const resource = { ...parsed, id: 1, proxyHostId: 2, createdAt: timestamp };
    expect<unknown>(c.WafExclusionSchema.parse(resource)).toEqual(resource);
    expect<unknown>(c.WafExclusionSchema.safeParse({ ...resource, note: undefined }).success).toBe(false);
    expect<unknown>(c.WafExclusionInputSchema.safeParse(resource).success).toBe(false);
    expect<unknown>(c.WafExclusionInputSchema.safeParse({ ...input, note: "x".repeat(201) }).success).toBe(false);
  }
  for (const input of [
    { kind: "rule_id", value: 942100 }, { kind: "rule_id", value: "crowdsecurity/a" }, { kind: "rule_name", value: "942100" },
    { kind: "path", value: "/a;return" }, { kind: "path", value: "~ /a" }, { kind: "parameter", value: "arg" },
    { kind: "path", value: "/", ruleId: "1" }, { kind: "path" },
  ]) expect<unknown>(c.WafExclusionInputSchema.safeParse(input).success).toBe(false);
  expect<unknown>(c.WafExclusionParamsSchema.parse({ hostId: "1", id: "2" })).toEqual({ hostId: 1, id: 2 });
  expect<unknown>(c.WafExclusionParamsSchema.safeParse({ hostId: 0, id: 2 }).success).toBe(false);
});

test("every P1 host input receives migration defaults while outputs require every field", () => {
  for (const entry of [
    { input: c.ProxyHostInputSchema, output: c.ProxyHostSchema, payload: legacyProxy, defaults: proxyDefaults },
    { input: c.RedirectionHostInputSchema, output: c.RedirectionHostSchema, payload: legacyRedirect, defaults: baseDefaults },
    { input: c.DeadHostInputSchema, output: c.DeadHostSchema, payload: legacyDead, defaults: baseDefaults },
  ]) {
    expect<unknown>(entry.input.parse(entry.payload)).toEqual({ ...entry.payload, ...entry.defaults });
    const resource = { ...entry.input.parse(entry.payload), ...metadata };
    expect<unknown>(entry.output.parse(resource)).toEqual(resource);
    expect<unknown>(entry.output.safeParse({ ...entry.payload, ...metadata }).success).toBe(false);
    for (const key of Object.keys(entry.defaults)) {
      expect<unknown>(entry.output.safeParse({ ...resource, [key]: undefined }).success).toBe(false);
      expect<unknown>(entry.input.safeParse({ ...entry.payload, [key]: {} }).success).toBe(false);
    }
  }
  const configured = { ...legacyProxy, healthCheck: true, healthCheckPath: "/healthz", wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null, wafMode: "block", wafRemediation: "captcha", wafBodyInspection: false,
    rateLimitPreset: "strict", headerPreset: "custom", customCsp: "default-src https:", hstsPreload: true,
    geoMode: "allow", geoCountries: ["TW"], forwardAuthUrl: "https://auth.example.test/verify", clientCaCertificateId: 2, proxyProtocolOut: true };
  expect<unknown>(c.ProxyHostInputSchema.parse(configured)).toEqual(configured);
  for (const patch of [{ forwardAuthUrl: "https://auth.test/\n" }, { clientCaCertificateId: 0 }, { customCsp: "a\r\nX: y" }, { geoCountries: ["ZZ"] }]) {
    expect<unknown>(c.ProxyHostInputSchema.safeParse({ ...legacyProxy, ...patch }).success).toBe(false);
  }
  expect<unknown>(c.DeadHostInputSchema.safeParse({ ...legacyDead, rateLimitPreset: "strict" }).success).toBe(false);
});

test("actual P1 acceptance.sh host payloads parse with the extended input schema", async () => {
  const script = await Bun.file(new URL("../../image/scripts/acceptance.sh", import.meta.url)).text();
  const templates = script.split("\n").filter((line) => line.includes("host_body=$(bun -e 'console.log(JSON.stringify({"));
  expect<unknown>(templates).toHaveLength(1);
  const template = templates[0]?.match(/JSON\.stringify\((\{[^\n]+\})\)/)?.[1];
  expect<unknown>(template).toBeDefined();
  const names = script.match(/for name in ([^;]+); do/)?.[1]?.split(" ") ?? [];
  expect<unknown>(names).toEqual(["acceptance.test", "auth.acceptance.test", "denied.acceptance.test"]);
  for (const name of names) {
    const list = name === "acceptance.test" ? null : name === "auth.acceptance.test" ? 21 : 22;
    const json = (template ?? "")
      .replaceAll("Number(process.argv[2])", "17")
      .replaceAll("JSON.parse(process.argv[3])", JSON.stringify(list))
      .replaceAll("process.argv[1]", JSON.stringify(name))
      .replaceAll("process.argv[4]", JSON.stringify("upstream"))
      .replace(/([{,])([A-Za-z][A-Za-z0-9]*):/g, '$1"$2":');
    const payload: unknown = JSON.parse(json);
    const parsed = c.ProxyHostInputSchema.parse(payload);
    expect<unknown>(parsed).toEqual({ ...payload as object, ...proxyDefaults });
    expect<unknown>(parsed.domainNames).toEqual([name]);
    expect<unknown>(parsed.accessListId).toBe(list);
    expect<unknown>(parsed.certificateId).toBe(17);
    expect<unknown>(c.ProxyHostInputSchema.parse({ ...parsed, forwardPort: 18098 }).forwardPort).toBe(18098);
    expect<unknown>(c.ProxyHostInputSchema.parse({ ...parsed, advancedConfig: "npc_deliberately_invalid_directive on;" }).advancedConfig).toBe("npc_deliberately_invalid_directive on;");
  }
});

const decision = { id: 1, value: "192.0.2.1", type: "ban", origin: "cscli", reason: "Manual ban", createdAt: timestamp, expiresAt: timestamp };
test("decision unban accepts only one IP or CIDR value and is exported from the index", () => {
  for (const value of ["203.0.113.9", "2001:db8::9", "203.0.113.0/24", "2001:db8::/64"]) {
    const input: c.DecisionUnban = { value };
    expect<unknown>(c.DecisionUnbanSchema.parse(input)).toEqual(input);
  }
  for (const input of [null, {}, { value: 1 }, { value: "host.test" }, { value: "203.0.113.9/33" },
    { value: "2001:db8::/129" }, { value: "--all" }, { value: "203.0.113.9; id" },
    { value: "203.0.113.9\n" }, { value: "203.0.113.9", id: 1 }, { value: "203.0.113.9", type: "ban" }]) {
    expect<unknown>(c.DecisionUnbanSchema.safeParse(input).success).toBe(false);
  }
  expect<unknown>(c.SecurityAuditActionSchema.parse("security.decisions.unban")).toBe("security.decisions.unban");
});
const alert = { id: 1, scenario: "crowdsecurity/http-probing", sourceIp: "::1", sourceCountry: null, hostId: null, hostName: null, matchedTarget: null, createdAt: timestamp, eventsCount: 2, decisionsCount: 1, appsec: null };
const entry = { value: "192.0.2.0/24", expiresAt: null, note: "Office", createdAt: timestamp };
const allowlist = { name: "npc-private", description: "Private networks", createdAt: timestamp, entries: [entry] };
const hubItem = { type: "collections", name: "crowdsecurity/nginx", status: "installed", localVersion: "1.0", hubVersion: null };
const hub = { items: [hubItem], snapshot: null, lastUpdateAt: null, lastUpgradeAt: null };
const geoip = { ...security.geoip, available: false };
const trusted = { ...security.trustedProxies, cloudflareCount: 0 };
const health = { running: false, pid: null, restarts: 0, lapi: false };
const crowdsec = { ...health, bouncerRegistered: false, machineRegistered: false, lastHubUpdate: null };
const resources: { schema: z.ZodType; value: object }[] = [
  { schema: c.DecisionSchema, value: decision }, { schema: c.DecisionCreateSchema, value: { value: "::/0", type: "captcha", duration: "30d", reason: "" } },
  { schema: c.AlertSchema, value: alert }, { schema: c.AlertSchema, value: { ...alert, sourceCountry: "TW", appsec: { matchedRules: ["942100", "crowdsecurity/rule"], uri: "/?attack='\"${jndi:ldap://x}", method: "GET" } } },
  { schema: c.AllowlistSchema, value: allowlist }, { schema: c.AllowlistEntrySchema, value: entry },
  { schema: c.AllowlistEntryInputSchema, value: { value: "::1", expiresAt: timestamp, note: "" } },
  { schema: c.HubItemSchema, value: hubItem }, { schema: c.HubStatusSchema, value: hub },
  { schema: c.AppsecRuleSchema, value: { name: "crowdsecurity/rule", description: "Rule", tags: ["cve"] } },
  { schema: c.GeoipStatusSchema, value: geoip }, { schema: c.TrustedProxiesStatusSchema, value: trusted },
  { schema: c.CrowdsecStatusSchema, value: crowdsec }, { schema: c.SecuritySettingsSchema, value: security },
  { schema: c.AdminHostSchema, value: adminHost }, { schema: c.CrowdsecHealthSchema, value: health },
];
test("all new public resources round trip and reject unknown fields", () => {
  for (const { schema, value } of resources) {
    expect<unknown>(schema.parse(JSON.parse(JSON.stringify(value)) as unknown)).toEqual(value);
    expect<unknown>(schema.safeParse({ ...value, unexpected: true }).success).toBe(false);
  }
  for (const outcome of ["upgraded", "unchanged", "rolled_back", "failed"]) {
    const result = { outcome, changed: ["crowdsecurity/nginx"], error: "Safe reason" };
    expect<unknown>(c.HubOperationResultSchema.parse(result)).toEqual(result);
  }
  expect<unknown>(c.HubOperationResultSchema.safeParse({ outcome: "applied", changed: [] }).success).toBe(false);
  for (const type of c.HubItemSchema.shape.type.options) expect<unknown>(c.HubItemSchema.safeParse({ ...hubItem, type }).success).toBe(true);
  for (const status of c.HubItemSchema.shape.status.options) expect<unknown>(c.HubItemSchema.safeParse({ ...hubItem, status }).success).toBe(true);
  expect<unknown>(c.SecurityAuditActionSchema.options).toHaveLength(31);
  expect<unknown>(c.SecurityAuditActionSchema.safeParse("security.unknown").success).toBe(false);
});

test("security mutations use the existing strict item/apply envelope", () => {
  const apply = { generationId: 1, status: "rolled_back", error: "Safe failure", nginxTestOutput: "test output" };
  const exclusion = { id: 1, proxyHostId: 2, createdAt: timestamp, kind: "path", value: "/api/", note: "" };
  for (const { schema, item } of [
    { schema: c.GeoipMutationResponseSchema, item: geoip },
    { schema: c.TrustedProxiesMutationResponseSchema, item: trusted },
    { schema: c.WafExclusionMutationResponseSchema, item: exclusion },
  ]) {
    expect<unknown>(schema.parse({ item, apply })).toEqual({ item, apply });
    expect<unknown>(schema.safeParse(item).success).toBe(false);
    expect<unknown>(schema.safeParse({ item, apply, unexpected: true }).success).toBe(false);
  }
});

test("security resource bounds reject malformed IDs, timestamps, counters, arrays and nested keys", () => {
  for (const patch of [{ id: 0 }, { value: "host.test" }, { type: "allow" }, { origin: "x".repeat(101) }, { reason: "x".repeat(201) }, { createdAt: "2026-10-30" }]) {
    expect<unknown>(c.DecisionSchema.safeParse({ ...decision, ...patch }).success).toBe(false);
  }
  for (const patch of [{ eventsCount: -1 }, { decisionsCount: 1.5 }, { sourceCountry: "ZZ" }, { sourceIp: "host.test" },
    { appsec: { matchedRules: Array(1001).fill("a"), uri: "/", method: "GET" } },
    { appsec: { matchedRules: [], uri: "a".repeat(8193), method: "GET" } },
    { appsec: { matchedRules: [], uri: "/", method: "GET", unexpected: true } }]) {
    expect<unknown>(c.AlertSchema.safeParse({ ...alert, ...patch }).success).toBe(false);
  }
  expect<unknown>(c.AllowlistSchema.safeParse({ ...allowlist, entries: Array(10001).fill(entry) }).success).toBe(false);
  expect<unknown>(c.AllowlistEntryInputSchema.safeParse({ value: "::1", expiresAt: "tomorrow", note: "" }).success).toBe(false);
  expect<unknown>(c.AllowlistsSchema.safeParse(Array(1001).fill(allowlist)).success).toBe(false);
  expect<unknown>(c.AllowlistEntryParamsSchema.parse({ name: "npc-private", value: "2001:db8::/64" }).value).toBe("2001:db8::/64");
  expect<unknown>(c.AllowlistEntryParamsSchema.safeParse({ name: "../x", value: "::1" }).success).toBe(false);
  for (const patch of [{ type: "other" }, { status: "other" }, { localVersion: "a".repeat(101) }, { name: "../a" }]) {
    expect<unknown>(c.HubItemSchema.safeParse({ ...hubItem, ...patch }).success).toBe(false);
  }
  expect<unknown>(c.HubStatusSchema.safeParse({ ...hub, items: Array(10001).fill(hubItem) }).success).toBe(false);
  expect<unknown>(c.HubOperationResultSchema.safeParse({ outcome: "unchanged", changed: Array(10001).fill("a/b") }).success).toBe(false);
  expect<unknown>(c.AppsecRuleSchema.safeParse({ name: "a/b", description: "", tags: Array(101).fill("x") }).success).toBe(false);
  expect<unknown>(c.AppsecRulesSchema.safeParse(Array(10001).fill({ name: "a/b", description: "", tags: [] })).success).toBe(false);
  expect<unknown>(c.WafExclusionsSchema.safeParse(Array(1001).fill({ kind: "path", value: "/", note: "", id: 1, proxyHostId: 1, createdAt: timestamp })).success).toBe(false);
  expect<unknown>(c.GeoipStatusSchema.safeParse({ ...geoip, source: "maxmind" }).success).toBe(false);
  expect<unknown>(c.TrustedProxiesStatusSchema.safeParse({ ...trusted, cloudflareCount: 10001 }).success).toBe(false);
  expect<unknown>(c.TrustedProxiesStatusSchema.safeParse({ ...trusted, manual: ["::1", "::1"] }).success).toBe(false);
  expect<unknown>(c.TrustedProxiesStatusSchema.safeParse({ ...trusted, manual: Array(1001).fill("::1") }).success).toBe(false);
  expect<unknown>(c.CrowdsecStatusSchema.safeParse({ ...crowdsec, pid: 0 }).success).toBe(false);
  expect<unknown>(c.CrowdsecStatusSchema.safeParse({ ...crowdsec, restarts: Number.MAX_SAFE_INTEGER + 1 }).success).toBe(false);
});

test("paged security queries validate exact filters, ranges, and shared pagination bounds", () => {
  expect<unknown>(c.DecisionQuerySchema.parse({ value: "::1", type: "ban", origin: "cscli" })).toEqual({ page: 1, perPage: 50, value: "::1", type: "ban", origin: "cscli" });
  expect<unknown>(c.AlertQuerySchema.parse({ page: "2", perPage: "10", scenario: "a/b", ip: "::1", from: timestamp, to: timestamp }).page).toBe(2);
  expect<unknown>(c.DecisionPageSchema.parse({ items: [decision], page: 1, perPage: 1, total: 1 }).items).toHaveLength(1);
  expect<unknown>(c.AlertPageSchema.safeParse({ items: [alert, alert], page: 1, perPage: 1, total: 2, truncated: true }).success).toBe(false);
  for (const truncated of [true, false]) expect(c.AlertPageSchema.parse({ items: [alert], page: 1, perPage: 1, total: 1, truncated }).truncated).toBe(truncated);
  for (const truncated of [undefined, "true", 1, null]) expect(c.AlertPageSchema.safeParse({ items: [alert], page: 1, perPage: 1, total: 1, truncated }).success).toBe(false);
  for (const input of [{ perPage: 201 }, { value: "bad" }, { type: "allow" }, { origin: "" }, { ip: "::1" }, { page: "1e2" }]) expect<unknown>(c.DecisionQuerySchema.safeParse(input).success).toBe(false);
  for (const input of [{ from: "2026-10-31T00:00:00Z", to: timestamp }, { ip: "bad" }, { from: "yesterday" }, { type: "ban" }]) expect<unknown>(c.AlertQuerySchema.safeParse(input).success).toBe(false);
});

test("settings patches expose secrets only on write and never inject defaults", () => {
  expect<unknown>(c.SecuritySettingsSchema.parse(security)).toEqual(security);
  const settings = { logs: { enabled: true, retentionDays: 7, maxTotalMiB: 1024 }, general: { language: "zh-TW" }, nginx: { defaultSite: { mode: "close_444" }, publicHttpsPort: 443 },
    acme: { email: null, directoryUrl: "https://ca.test/", caBundlePath: null, profile: null, keyType: "ec256", tosAcceptedAt: null }, security,
    updates: { checkEveryHours: 6, githubToken: false, nvdApiKey: false, manifestUrl: null,
      autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: true }, hubHour: 4 },
    notifications: { defaultThreshold: "high", wafDigest: true, loginAnomalies: true }, mcp: { enabled: false } };
  expect<unknown>(c.SettingsSchema.parse(settings)).toEqual(settings);
  expect<unknown>(c.SettingsSchema.safeParse({ ...settings, security: undefined }).success).toBe(false);
  for (const key of Object.keys(security)) expect<unknown>(c.SecuritySettingsSchema.safeParse({ ...security, [key]: undefined }).success).toBe(false);
  for (const field of ["captchaSecretKey", "consoleEnrolKey"]) {
    for (const value of ["secret-value", "s".repeat(4096), null]) {
      expect<unknown>(c.SecuritySettingsPatchSchema.parse({ [field]: value })).toEqual({ [field]: value });
      expect<unknown>(c.SettingsPatchSchema.parse({ security: { [field]: value } })).toEqual({ security: { [field]: value } });
      expect<unknown>(c.SecuritySettingsSchema.safeParse({ ...security, [field]: value }).success).toBe(false);
      expect<unknown>(c.SettingsSchema.safeParse({ ...settings, security: { ...security, [field]: value } }).success).toBe(false);
    }
    for (const value of ["", "has space", "a\n", "x".repeat(4097)]) expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ [field]: value }).success).toBe(false);
  }
  for (const field of ["captchaSecretEnc", "consoleEnrolKeyEnc", "bouncerKeyEnc"]) expect<unknown>(c.SecuritySettingsSchema.safeParse({ ...security, [field]: "sealed" }).success).toBe(false);
  for (const patch of [{}, { paranoiaLevel: 0 }, { paranoiaLevel: 5 }, { paranoiaLevel: 1.5 }, { appsecFailureAction: "allow" },
    { appsecBodyLimitBytes: 0 }, { appsecBodyLimitBytes: 16777217 }, { captcha: { provider: "hcaptcha", siteKey: "x" } },
    { captcha: { provider: "turnstile", siteKey: "x", secretKey: "secret" } }, { trustedProxies: {} },
    { trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: timestamp } },
    { geoip: { enabled: true, source: "dbip-lite" } }, { hub: { snapshot: null } }]) expect<unknown>(c.SecuritySettingsPatchSchema.safeParse(patch).success).toBe(false);
  for (const patch of [{ paranoiaLevel: 4 }, { appsecBodyLimitBytes: 1 }, { appsecBodyLimitBytes: 16777216 },
    { captcha: { provider: "turnstile", siteKey: "site-key" } }, { geoip: { enabled: true } },
    { trustedProxies: { manual: ["192.0.2.0/24", "2001:db8::/32"], cloudflare: true } }, { passkeyLogin: false }]) {
    expect<unknown>(c.SecuritySettingsPatchSchema.parse(patch)).toEqual(patch);
  }
  for (const siteKey of ["", "x".repeat(257), "a b", "a\n", "a\u202e"]) expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ captcha: { provider: "turnstile", siteKey } }).success).toBe(false);
  expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ captcha: { provider: "turnstile", siteKey: "x".repeat(256) } }).success).toBe(true);
  const maximumCidrs = Array.from({ length: 1000 }, (_, i) => `10.0.${Math.floor(i / 256)}.${i % 256}`);
  expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ trustedProxies: { manual: maximumCidrs, cloudflare: false } }).success).toBe(true);
  expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ trustedProxies: { manual: [...maximumCidrs, "::1"], cloudflare: false } }).success).toBe(false);
  expect<unknown>(c.SettingsPatchSchema.safeParse({ security: {} }).success).toBe(false);
});

test("admin host validation requires a concrete domain and certificate when enabled", () => {
  const enabled = { ...adminHost, enabled: true, domainName: "admin.example.test", certificateId: 1 };
  expect<unknown>(c.AdminHostSchema.parse(enabled)).toEqual(enabled);
  expect<unknown>(c.SecuritySettingsPatchSchema.parse({ adminHost: enabled })).toEqual({ adminHost: enabled });
  for (const patch of [{ domainName: null }, { certificateId: null }, { certificateId: 0 }, { domainName: "*.example.test" },
    { domainName: "https://admin.test" }, { domainName: "Admin.test" }, { clientCaCertificateId: 0 }, { allowCidrs: ["all"] },
    { allowCidrs: ["::1", "::1"] }, { unexpected: true }]) {
    const value = { ...enabled, ...patch };
    expect<unknown>(c.AdminHostSchema.safeParse(value).success).toBe(false);
    expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ adminHost: value }).success).toBe(false);
    expect<unknown>(c.SecuritySettingsSchema.safeParse({ ...security, adminHost: value }).success).toBe(false);
  }
  expect<unknown>(c.SecuritySettingsPatchSchema.safeParse({ adminHost: { enabled: true } }).success).toBe(false);
});

test("healthz preserves every P0/P1 field and adds an optional strict CrowdSec field", () => {
  const old = { status: "ok", version: "0.1.0", uptimeSeconds: 1.5, nginx: { running: true, pid: 10, restarts: 1 }, inventory: { nginx: "1.30.6", openssl: "3.5.9", bun: "1.4.2" } };
  expect<unknown>(c.HealthzSchema.parse(old)).toEqual(old);
  expect<unknown>(c.HealthzSchema.parse({ ...old, crowdsec: health })).toEqual({ ...old, crowdsec: health });
  for (const patch of [{ lapi: undefined }, { pid: -1 }, { restarts: -1 }, { running: "true" }, { lastHubUpdate: null }]) expect<unknown>(c.HealthzSchema.safeParse({ ...old, crowdsec: { ...health, ...patch } }).success).toBe(false);
});
