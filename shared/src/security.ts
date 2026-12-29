import { z } from "zod";
import { IdParamsSchema, IdSchema, OutputTextSchema, PageQuerySchema, TimestampSchema, mutationResponseSchema, pageSchema } from "./api";
import { Cidr, Hostname, HttpUrl, IpAddress, LocationPath } from "./grammars";

export const WafModeSchema = z.enum(["off", "detect", "block"]);
export const WafRemediationSchema = z.enum(["ban", "captcha"]);
export const WafCategoryKeySchema = z.enum(["method", "scanner", "protocol", "protocol-attack", "multipart", "lfi", "rfi", "rce",
  "php", "generic", "xss", "sqli", "fixation", "java"]);
export type WafCategoryKey = z.infer<typeof WafCategoryKeySchema>;
const wafParanoiaLevel = z.number().int().min(1).max(4).nullable();
const wafDisabledCategories = z.array(WafCategoryKeySchema).max(14).transform((values) => [...new Set(values)]);
const wafAnomalyThreshold = z.number().int().min(3).max(100).nullable();
export const RateLimitPresetSchema = z.enum(["off", "relaxed", "standard", "strict"]);
export const HeaderPresetSchema = z.enum(["basic", "strict", "custom"]);
export const GeoModeSchema = z.enum(["off", "allow", "deny"]);

export const CustomCsp = z.string().max(4096).refine((value) => !/[^\x20-\x7e]|['"]/.test(value),
  "Use at most 4096 printable ASCII characters without single or double quotes, newlines, or controls")
  .describe("Printable ASCII CSP, at most 4096 characters, without single or double quotes or controls; empty is allowed.");

export const CountryCode = z.enum([
  "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
  "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY", "BZ",
  "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ",
  "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR",
  "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY",
  "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP",
  "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY",
  "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ",
  "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY",
  "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ",
  "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ",
  "VA", "VC", "VE", "VG", "VI", "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
]).describe("An assigned uppercase ISO 3166-1 alpha-2 country code.");
export const CountryCodes = z.array(CountryCode).max(250)
  .refine((values) => new Set(values).size === values.length, "Country codes must be unique")
  .describe("At most 250 unique assigned uppercase ISO 3166-1 alpha-2 country codes; empty is allowed.");
export const RuleId = z.string().min(1).max(7).regex(/^[1-9][0-9]{0,6}(?![\s\S])/)
  .describe("A canonical decimal string from 1 through 9999999, without leading zeros.");
export const RuleName = z.string().min(3).max(200).regex(/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+(?![\s\S])/)
  .describe("A namespace/name matching [A-Za-z0-9-]+/[A-Za-z0-9._-]+ (upstream hub names keep their case, e.g. crowdsecurity/vpatch-CVE-2021-44228), at most 200 characters.");
export const WafTarget = z.string().max(150)
  .regex(/^(ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.-]{1,128}(?![\s\S])/)
  .describe("A literal CRS collection:key target; no regex or wildcard targets.");
const hitCount = z.number().int().nonnegative();
export const WafCatalogueSchema = z.strictObject({
  crsVersion: z.string().max(64).nullable(), paranoiaLevel: z.number().int().min(1).max(4),
  categories: z.array(z.strictObject({ key: WafCategoryKeySchema,
    rules: z.strictObject({ pl1: z.number().int(), pl2: z.number().int(), pl3: z.number().int(), pl4: z.number().int() }), hits24h: hitCount })).max(20),
  virtualPatches: z.array(z.strictObject({ name: RuleName, cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,7}$/)).max(20),
    description: z.string().max(4096), hits24h: hitCount })).max(5000),
  genericRules: z.array(z.strictObject({ name: RuleName, description: z.string().max(4096), hits24h: hitCount })).max(5000),
  hitsTruncated: z.boolean(), generatedAt: TimestampSchema,
});
export type WafCatalogue = z.infer<typeof WafCatalogueSchema>;
export const DecisionDuration = z.string().min(2).max(16).regex(/^[0-9]+[smhd](?![\s\S])/)
  .refine((value) => {
    const unit = value.slice(-1);
    const multiplier = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400;
    const seconds = Number(value.slice(0, -1)) * multiplier;
    return seconds >= 1 && seconds <= 30 * 86400;
  }, "Duration must be positive and at most 30 days")
  .describe("1–15 decimal digits followed by s, m, h, or d, representing 1 second through 30 days.");
export const SecurityNote = z.string().max(200).refine((value) => !/\p{C}/u.test(value))
  .describe("At most 200 printable Unicode characters; empty is allowed.");
export const AllowlistName = z.string().min(1).max(100).regex(/^[a-z0-9][a-z0-9_-]*(?![\s\S])/)
  .describe("1–100 lowercase ASCII letters, digits, underscores, or hyphens, starting with a letter or digit.");
export const HttpMethod = z.string().min(1).max(32).regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+(?![\s\S])/)
  .describe("An HTTP method token of 1–32 ASCII token characters.");

const exclusionFields = { note: SecurityNote };
const exclusionInputFields = { note: SecurityNote.default("") };
const exclusionResourceFields = { id: IdSchema, proxyHostId: IdSchema, createdAt: TimestampSchema };
export const WafExclusionInputSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("rule_id"), value: RuleId, ...exclusionInputFields }),
  z.strictObject({ kind: z.literal("rule_name"), value: RuleName, ...exclusionInputFields }),
  z.strictObject({ kind: z.literal("path"), value: LocationPath, ...exclusionInputFields }),
  z.strictObject({ kind: z.literal("target"), ruleId: RuleId.nullable(), target: WafTarget, ...exclusionInputFields }),
]);
export const WafExclusionSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("rule_id"), value: RuleId, ...exclusionFields, ...exclusionResourceFields }),
  z.strictObject({ kind: z.literal("rule_name"), value: RuleName, ...exclusionFields, ...exclusionResourceFields }),
  z.strictObject({ kind: z.literal("path"), value: LocationPath, ...exclusionFields, ...exclusionResourceFields }),
  z.strictObject({ kind: z.literal("target"), ruleId: RuleId.nullable(), target: WafTarget, ...exclusionFields, ...exclusionResourceFields }),
]);
export const WafExclusionParamsSchema = z.strictObject({ hostId: IdParamsSchema.shape.id, id: IdParamsSchema.shape.id });
export const WafExclusionsSchema = z.array(WafExclusionSchema).max(1000);
export const WafExclusionMutationResponseSchema = mutationResponseSchema(WafExclusionSchema);

export const DecisionCreateSchema = z.strictObject({ value: Cidr, type: WafRemediationSchema, duration: DecisionDuration, reason: SecurityNote });
export const DecisionUnbanSchema = z.strictObject({ value: Cidr });
export const DecisionSchema = z.strictObject({
  id: IdSchema, value: Cidr, type: WafRemediationSchema, origin: z.string().min(1).max(100), reason: SecurityNote,
  createdAt: TimestampSchema, expiresAt: TimestampSchema,
});
export const DecisionQuerySchema = PageQuerySchema.extend({
  value: Cidr.optional(), type: WafRemediationSchema.optional(), origin: z.string().min(1).max(100).optional(),
});
export const DecisionPageSchema = pageSchema(DecisionSchema);
export const AlertSchema = z.strictObject({
  id: IdSchema, scenario: z.string().min(1).max(200), sourceIp: IpAddress, sourceCountry: CountryCode.nullable(),
  hostId: IdSchema.nullable(), hostName: z.string().min(1).max(253).nullable(),
  matchedTarget: WafTarget.nullable(),
  createdAt: TimestampSchema, eventsCount: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  decisionsCount: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  appsec: z.strictObject({
    matchedRules: z.array(z.string().min(1).max(200)).max(1000), uri: z.string().max(8192), method: HttpMethod,
  }).nullable(),
});
export const AlertQuerySchema = PageQuerySchema.extend({
  scenario: z.string().min(1).max(200).regex(/^[^\p{Cc}]+$/u).optional(), ip: IpAddress.optional(), from: TimestampSchema.optional(), to: TimestampSchema.optional(),
}).refine((value) => !value.from || !value.to || Date.parse(value.from) <= Date.parse(value.to), "from must be at or before to");
export const AlertPageSchema = pageSchema(AlertSchema).extend({ truncated: z.boolean() });

export const AllowlistEntryInputSchema = z.strictObject({ value: Cidr, expiresAt: TimestampSchema.nullable(), note: SecurityNote });
export const AllowlistEntrySchema = AllowlistEntryInputSchema.extend({ createdAt: TimestampSchema });
export const AllowlistSchema = z.strictObject({
  name: AllowlistName, description: z.string().max(4096), createdAt: TimestampSchema, entries: z.array(AllowlistEntrySchema).max(10000),
});
export const AllowlistsSchema = z.array(AllowlistSchema).max(1000);
export const AllowlistParamsSchema = z.strictObject({ name: AllowlistName });
export const AllowlistEntryParamsSchema = AllowlistParamsSchema.extend({ value: Cidr });

export const HubItemSchema = z.strictObject({
  type: z.enum(["collections", "parsers", "scenarios", "postoverflows", "appsec-configs", "appsec-rules", "contexts"]),
  name: RuleName, status: z.enum(["installed", "upgradable", "disabled", "not_installed", "tainted"]),
  localVersion: z.string().min(1).max(100).nullable(), hubVersion: z.string().min(1).max(100).nullable(),
});
const hubSettingsFields = {
  snapshot: z.string().min(1).max(256).nullable(), lastUpdateAt: TimestampSchema.nullable(), lastUpgradeAt: TimestampSchema.nullable(),
};
export const HubStatusSchema = z.strictObject({ items: z.array(HubItemSchema).max(10000), ...hubSettingsFields });
export const HubOperationResultSchema = z.strictObject({
  outcome: z.enum(["upgraded", "unchanged", "rolled_back", "failed"]), changed: z.array(RuleName).max(10000), error: OutputTextSchema.optional(),
});
const ipsCount = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
export const IpsSwitchSchema = z.strictObject({ enabled: z.boolean() });
export const IpsStatusSchema = z.strictObject({
  installed: z.boolean(), enabled: z.boolean(), container: z.boolean(), running: z.boolean(), version: z.string().min(1).max(100).regex(/^[\x20-\x7e]+(?![\s\S])/).nullable(),
  uptimeSeconds: ipsCount.nullable(),
  rules: z.strictObject({ loaded: ipsCount.nullable(), failed: ipsCount.nullable(), updatedAt: TimestampSchema.nullable() }),
  capture: z.strictObject({ packets: ipsCount.nullable(), drops: ipsCount.nullable() }), alertsLast24h: ipsCount,
});
export const IpsRulesUpdateSchema = z.strictObject({
  outcome: z.enum(["applied", "unchanged", "rolled_back", "failed"]), running: z.boolean(),
  count: ipsCount, updatedAt: TimestampSchema.nullable(), error: z.string().min(1).max(200).regex(/^[\x20-\x7e]+(?![\s\S])/).optional(),
});
export type IpsSwitch = z.infer<typeof IpsSwitchSchema>;
export type IpsStatus = z.infer<typeof IpsStatusSchema>;
export type IpsRulesUpdate = z.infer<typeof IpsRulesUpdateSchema>;
export const AppsecRuleSchema = z.strictObject({ name: RuleName, description: z.string().max(4096), tags: z.array(z.string().min(1).max(100)).max(100) });
export const AppsecRulesSchema = z.array(AppsecRuleSchema).max(10000);
const geoipSettingsFields = {
  enabled: z.boolean(), source: z.literal("dbip-lite"), edition: z.string().min(1).max(100).nullable(), updatedAt: TimestampSchema.nullable(),
};
export const GeoipStatusSchema = z.strictObject({ ...geoipSettingsFields, available: z.boolean() });
const cidrs = z.array(Cidr).max(1000).refine((values) => new Set(values).size === values.length, "CIDRs must be unique");
const trustedProxyInputFields = { manual: cidrs, cloudflare: z.boolean() };
const trustedProxyFields = { ...trustedProxyInputFields, cloudflareUpdatedAt: TimestampSchema.nullable() };
export const TrustedProxiesStatusSchema = z.strictObject({ ...trustedProxyFields, cloudflareCount: z.number().int().min(0).max(10000) });
export const CrowdsecHealthSchema = z.strictObject({
  running: z.boolean(), pid: IdSchema.nullable(), restarts: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER), lapi: z.boolean(),
});
export const CrowdsecStatusSchema = CrowdsecHealthSchema.extend({
  bouncerRegistered: z.boolean(), machineRegistered: z.boolean(), lastHubUpdate: TimestampSchema.nullable(),
});

export const AdminHostSchema = z.strictObject({
  enabled: z.boolean(), domainName: Hostname.nullable(), certificateId: IdSchema.nullable(), allowCidrs: cidrs,
  clientCaCertificateId: IdSchema.nullable(), http3: z.boolean(),
}).superRefine((value, context) => {
  if (!value.enabled) return;
  if (value.domainName === null) context.addIssue({ code: "custom", path: ["domainName"], message: "An enabled admin host requires a domain name" });
  if (value.certificateId === null) context.addIssue({ code: "custom", path: ["certificateId"], message: "An enabled admin host requires a certificate" });
});
const captcha = z.strictObject({ provider: z.literal("turnstile"), siteKey: z.string().min(1).max(256).refine((value) => !/[\s\p{C}]/u.test(value)) }).nullable();
const securityWritableFields = {
  paranoiaLevel: z.number().int().min(1).max(4), appsecFailureAction: z.enum(["passthrough", "deny"]),
  appsecBodyLimitBytes: z.number().int().min(1).max(16777216), captcha, communityBlocklist: z.boolean(),
  proxyProtocolIn: z.boolean(), privacyLogging: z.boolean(), adminHost: AdminHostSchema, passkeyLogin: z.boolean(),
};
export const SecuritySettingsSchema = z.strictObject({
  ...securityWritableFields, trustedProxies: z.strictObject(trustedProxyFields),
  geoip: z.strictObject(geoipSettingsFields), hub: z.strictObject(hubSettingsFields),
});
const secret = z.string().min(1).max(4096).refine((value) => !/[\s\p{C}]/u.test(value)).nullable();
export const SecuritySettingsPatchSchema = z.strictObject({
  ...securityWritableFields, trustedProxies: z.strictObject(trustedProxyInputFields),
  geoip: z.strictObject({ enabled: z.boolean() }), captchaSecretKey: secret, consoleEnrolKey: secret,
}).partial().refine((value) => Object.values(value).some((item) => item !== undefined), "Provide at least one security setting");
export const GeoipMutationResponseSchema = mutationResponseSchema(GeoipStatusSchema);
export const TrustedProxiesMutationResponseSchema = mutationResponseSchema(TrustedProxiesStatusSchema);

export const SecurityAuditActionSchema = z.enum([
  "security.settings.update", "security.decisions.create", "security.decisions.delete", "security.decisions.unban",
  "security.allowlists.entries.create", "security.allowlists.entries.delete", "security.hub.update", "security.hub.upgrade",
  "security.geoip.update", "security.trusted-proxies.refresh", "security.waf-exclusions.create", "security.waf-exclusions.delete",
  "security.passkeys.register", "security.passkeys.login", "security.passkeys.rename", "security.passkeys.delete",
  "updates.advisory.update", "updates.check", "notifications.channels.create", "notifications.channels.update",
  "notifications.channels.delete", "notifications.channels.test", "notifications.outbox.retry",
  "updates.auto_apply.hub", "updates.auto_apply.geoip", "updates.auto_apply.cloudflare", "updates.auto_apply.ips", "security.ips.rules.update", "security.ips.update",
  "backup.create", "backup.restore",
]);

export const hostSecurityFields = {
  wafMode: WafModeSchema, headerPreset: HeaderPresetSchema, customCsp: CustomCsp, hstsPreload: z.boolean(),
  geoMode: GeoModeSchema, geoCountries: CountryCodes,
};
export const hostSecurityInputFields = {
  wafMode: WafModeSchema.default("off"), headerPreset: HeaderPresetSchema.default("basic"), customCsp: CustomCsp.default(""),
  hstsPreload: z.boolean().default(false), geoMode: GeoModeSchema.default("off"), geoCountries: CountryCodes.default([]),
};
export const proxySecurityFields = {
  wafParanoiaLevel, wafDisabledCategories, wafAnomalyThreshold,
  ...hostSecurityFields, wafRemediation: WafRemediationSchema, wafBodyInspection: z.boolean(), rateLimitPreset: RateLimitPresetSchema,
  forwardAuthUrl: HttpUrl.nullable(), clientCaCertificateId: IdSchema.nullable(), proxyProtocolOut: z.boolean(),
};
export const proxySecurityInputFields = {
  wafParanoiaLevel: wafParanoiaLevel.default(null), wafDisabledCategories: wafDisabledCategories.default([]),
  wafAnomalyThreshold: wafAnomalyThreshold.default(null),
  ...hostSecurityInputFields, wafRemediation: WafRemediationSchema.default("ban"), wafBodyInspection: z.boolean().default(true),
  rateLimitPreset: RateLimitPresetSchema.default("off"), forwardAuthUrl: HttpUrl.nullable().default(null),
  clientCaCertificateId: IdSchema.nullable().default(null), proxyProtocolOut: z.boolean().default(false),
};

export type WafMode = z.infer<typeof WafModeSchema>;
export type WafRemediation = z.infer<typeof WafRemediationSchema>;
export type RateLimitPreset = z.infer<typeof RateLimitPresetSchema>;
export type HeaderPreset = z.infer<typeof HeaderPresetSchema>;
export type GeoMode = z.infer<typeof GeoModeSchema>;
export type WafExclusion = z.infer<typeof WafExclusionSchema>;
export type WafExclusionInput = z.infer<typeof WafExclusionInputSchema>;
export type Decision = z.infer<typeof DecisionSchema>;
export type DecisionCreate = z.infer<typeof DecisionCreateSchema>;
export type DecisionUnban = z.infer<typeof DecisionUnbanSchema>;
export type DecisionQuery = z.infer<typeof DecisionQuerySchema>;
export type Alert = z.infer<typeof AlertSchema>;
export type AlertQuery = z.infer<typeof AlertQuerySchema>;
export type Allowlist = z.infer<typeof AllowlistSchema>;
export type AllowlistEntry = z.infer<typeof AllowlistEntrySchema>;
export type AllowlistEntryInput = z.infer<typeof AllowlistEntryInputSchema>;
export type HubItem = z.infer<typeof HubItemSchema>;
export type HubStatus = z.infer<typeof HubStatusSchema>;
export type HubOperationResult = z.infer<typeof HubOperationResultSchema>;
export type AppsecRule = z.infer<typeof AppsecRuleSchema>;
export type GeoipStatus = z.infer<typeof GeoipStatusSchema>;
export type TrustedProxiesStatus = z.infer<typeof TrustedProxiesStatusSchema>;
export type CrowdsecStatus = z.infer<typeof CrowdsecStatusSchema>;
const securityCount = z.number().int().nonnegative();
export const SecurityStatusSchema = CrowdsecStatusSchema.extend({
  activeDecisions: securityCount, alertsLast24h: securityCount,
  hosts: z.strictObject({ off: securityCount, detect: securityCount, block: securityCount }),
  hubUpgradableCount: securityCount, geoip: GeoipStatusSchema, trustedProxies: TrustedProxiesStatusSchema, trustedProxiesCount: securityCount,
});
export type SecurityStatus = z.infer<typeof SecurityStatusSchema>;
export type CrowdsecHealth = z.infer<typeof CrowdsecHealthSchema>;
export type SecuritySettings = z.infer<typeof SecuritySettingsSchema>;
export type SecuritySettingsPatch = z.infer<typeof SecuritySettingsPatchSchema>;
export type AdminHost = z.infer<typeof AdminHostSchema>;
export type SecurityAuditAction = z.infer<typeof SecurityAuditActionSchema>;
