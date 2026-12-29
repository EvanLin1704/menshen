import { z } from "zod";
import { IdSchema, PageQuerySchema, TimestampSchema, pageSchema } from "./api";
import { Hostname, HttpUrl, IpAddress } from "./grammars";

export const SeveritySchema = z.enum(["critical", "high", "medium", "low"]);
export const ComponentNameSchema = z.string().min(1).max(64).regex(/^[a-z0-9][a-z0-9.-]{0,63}(?![\s\S])/);
export const VersionTextSchema = z.string().min(1).max(64).regex(/^[\x21-\x7e]+(?![\s\S])/);
export const IntelSourceKindSchema = z.enum([
  "github_releases", "github_tags", "nginx_advisories", "openssl_secjson", "osv", "nvd", "crowdsec_hub", "dbip", "cloudflare", "manifest", "alpine_apkindex",
]);
const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const sourceName = z.string().min(1).max(64);
const errorText = z.string().max(500);
function nonempty(value: object): boolean { return Object.values(value).some((item) => item !== undefined); }

export const InventoryItemSchema = z.strictObject({
  component: ComponentNameSchema, label: z.string().min(1).max(200).refine((value) => !/\p{C}/u.test(value)),
  version: VersionTextSchema, kind: z.enum(["image", "runtime", "hub", "data"]),
  latestVersion: VersionTextSchema.nullable(), newer: z.boolean(), releaseUrl: HttpUrl.nullable(),
  advisories: z.strictObject({
    critical: count.max(100000), high: count.max(100000), medium: count.max(100000), low: count.max(100000),
  }),
  sources: z.array(IntelSourceKindSchema).max(16), sourceStatus: z.enum(["ok", "stale", "failed", "none"]),
});
export const InventorySchema = z.strictObject({ items: z.array(InventoryItemSchema).max(500), generatedAt: TimestampSchema });

export const ReleaseSchema = z.strictObject({
  id: IdSchema, component: ComponentNameSchema, version: VersionTextSchema, publishedAt: TimestampSchema.nullable(),
  url: HttpUrl.nullable(), isNewer: z.boolean(), seenAt: TimestampSchema, notifiedAt: TimestampSchema.nullable(),
});
export const ReleaseQuerySchema = PageQuerySchema.extend({
  component: ComponentNameSchema.optional(), newerOnly: z.coerce.boolean().optional(),
});
export const ReleasePageSchema = pageSchema(ReleaseSchema);

export const AdvisoryIdSchema = z.string().min(1).max(48).regex(
  /^(?:CVE-\d{4}-\d{4,7}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|[A-Z][A-Z0-9]{1,15}-\d{4}-[A-Za-z0-9.-]{1,32})(?![\s\S])/,
);
export const AdvisoryStatusSchema = z.enum(["open", "fixed_in_image", "ignored", "not_affected"]);
export const AdvisorySchema = z.strictObject({
  id: AdvisoryIdSchema, component: ComponentNameSchema, source: IntelSourceKindSchema, severity: SeveritySchema,
  cvss: z.number().min(0).max(10).nullable(), summary: z.string().max(500).refine((value) => !/\p{C}/u.test(value)),
  url: HttpUrl.nullable(), affected: z.string().max(200), fixedVersion: VersionTextSchema.nullable(),
  publishedAt: TimestampSchema.nullable(), seenAt: TimestampSchema, status: AdvisoryStatusSchema,
  ignoredUntil: TimestampSchema.nullable(), note: z.string().max(500),
});
export const AdvisoryQuerySchema = PageQuerySchema.extend({
  component: ComponentNameSchema.optional(), severity: SeveritySchema.optional(), status: AdvisoryStatusSchema.optional(),
});
export const AdvisoryPageSchema = pageSchema(AdvisorySchema);
export const AdvisoryUpdateSchema = z.strictObject({
  status: z.enum(["open", "ignored"]).optional(), ignoredUntil: TimestampSchema.nullable().optional(), note: z.string().max(500).optional(),
}).refine(nonempty, "Provide at least one advisory field");

export const IntelSourceSchema = z.strictObject({
  name: sourceName, kind: IntelSourceKindSchema, url: HttpUrl, etag: z.string().max(200).nullable(),
  lastModified: z.string().max(64).nullable(), lastCheckedAt: TimestampSchema.nullable(), nextCheckAt: TimestampSchema.nullable(),
  lastStatus: z.enum(["never", "ok", "not_modified", "failed"]), lastError: errorText.nullable(), consecutiveFailures: count,
});
export const IntelSourcesSchema = z.strictObject({ items: z.array(IntelSourceSchema).max(100), running: z.boolean() });
export const CheckRequestSchema = z.strictObject({ source: sourceName.optional() });
export const CheckResultSchema = z.strictObject({
  startedAt: TimestampSchema, finishedAt: TimestampSchema,
  results: z.array(z.strictObject({
    name: sourceName, status: z.enum(["ok", "not_modified", "failed", "skipped"]), releases: count, advisories: count, error: errorText.nullable(),
  })).max(100),
});

export function isManifestUrl(value: string): boolean {
  if (!value.startsWith("https://") || !HttpUrl.safeParse(value).success) return false;
  const url = new URL(value);
  const remainder = value.slice("https://".length);
  const authority = remainder.split(/[/?]/)[0] ?? "";
  const rawPath = remainder.slice(authority.length).split("?")[0] ?? "";
  return Hostname.safeParse(url.hostname).success && !IpAddress.safeParse(url.hostname).success &&
    (authority === url.hostname || authority === `${url.hostname}:443`) && rawPath.length <= 512 && url.pathname.length <= 512;
}
export const ManifestUrlSchema = HttpUrl.refine(isManifestUrl,
  "Use an HTTPS hostname, no IP literals or credentials, only omitted port or :443, and a path of at most 512 characters");

const updatesFields = {
  checkEveryHours: z.number().int().min(1).max(24), githubToken: z.boolean(), nvdApiKey: z.boolean(),
  manifestUrl: ManifestUrlSchema.nullable(),
  autoApply: z.strictObject({ hubRules: z.boolean(), geoip: z.boolean(), cloudflare: z.boolean(), ipsRules: z.boolean().default(true) }),
  hubHour: z.number().int().min(0).max(23),
};
export const UpdatesSettingsSchema = z.strictObject(updatesFields);
export const UpdatesSettingsPatchSchema = z.strictObject({
  ...updatesFields, githubTokenValue: z.string().min(20).max(255).nullable(), nvdApiKeyValue: z.string().min(16).max(128).nullable(),
}).partial().refine(nonempty, "Provide at least one updates setting");

export type Severity = z.infer<typeof SeveritySchema>;
export type ComponentName = z.infer<typeof ComponentNameSchema>;
export type VersionText = z.infer<typeof VersionTextSchema>;
export type IntelSourceKind = z.infer<typeof IntelSourceKindSchema>;
export type InventoryItem = z.infer<typeof InventoryItemSchema>;
export type Inventory = z.infer<typeof InventorySchema>;
export type Release = z.infer<typeof ReleaseSchema>;
export type ReleaseQuery = z.infer<typeof ReleaseQuerySchema>;
export type AdvisoryId = z.infer<typeof AdvisoryIdSchema>;
export type AdvisoryStatus = z.infer<typeof AdvisoryStatusSchema>;
export type Advisory = z.infer<typeof AdvisorySchema>;
export type AdvisoryQuery = z.infer<typeof AdvisoryQuerySchema>;
export type AdvisoryUpdate = z.infer<typeof AdvisoryUpdateSchema>;
export type IntelSource = z.infer<typeof IntelSourceSchema>;
export type IntelSources = z.infer<typeof IntelSourcesSchema>;
export type CheckRequest = z.infer<typeof CheckRequestSchema>;
export type CheckResult = z.infer<typeof CheckResultSchema>;
export type UpdatesSettings = z.infer<typeof UpdatesSettingsSchema>;
export type UpdatesSettingsPatch = z.infer<typeof UpdatesSettingsPatchSchema>;
