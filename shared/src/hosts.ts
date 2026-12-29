import { LogsSettingsSchema } from "./logs";
import { McpSettingsSchema } from "./mcp";
import { z } from "zod";
import { ApplyResultSchema, IdSchema, OutputTextSchema, TimestampSchema, mutationResponseSchema, pageSchema } from "./api";
import { ActorTypeSchema } from "./auth";
import { AdvancedConfig, Cidr, DomainNames, Email, ForwardHost, HttpUrl, LocationPath, Name, Password, Port, Username } from "./grammars";
import { LanguageSchema } from "./i18n/language";
import { proxyHealthFields, proxyHealthInputFields, streamHealthFields, streamHealthInputFields } from "./health";
import { UpdatesSettingsPatchSchema, UpdatesSettingsSchema } from "./intel";
import { NotificationsSettingsPatchSchema, NotificationsSettingsSchema } from "./notifications";
import { CountryCodes, GeoModeSchema, SecuritySettingsPatchSchema, SecuritySettingsSchema, hostSecurityFields, hostSecurityInputFields, proxySecurityFields, proxySecurityInputFields } from "./security";

const resourceFields = {
  id: IdSchema,
  ownerUserId: IdSchema,
  createdAt: TimestampSchema,
  updatedAt: TimestampSchema,
};
export const ForwardSchemeSchema = z.enum(["http", "https"]);
export const KeyTypeSchema = z.enum(["ec256", "ec384", "rsa2048", "rsa4096"]);
export const LocationInputSchema = z.strictObject({
  path: LocationPath,
  forwardScheme: ForwardSchemeSchema,
  forwardHost: ForwardHost,
  forwardPort: Port,
  advancedConfig: AdvancedConfig,
});
export const LocationSchema = LocationInputSchema.extend({
  id: IdSchema, proxyHostId: IdSchema, position: z.number().int().min(0).max(99),
});
const tlsFields = {
  certificateId: IdSchema.nullable(),
  sslForced: z.boolean(),
  http3: z.boolean(),
  hstsEnabled: z.boolean(),
  hstsSubdomains: z.boolean(),
};
const proxyFields = {
  domainNames: DomainNames,
  forwardScheme: ForwardSchemeSchema,
  forwardHost: ForwardHost,
  forwardPort: Port,
  ...tlsFields,
  allowWebsocketUpgrade: z.boolean(),
  blockExploits: z.boolean(),
  cachingEnabled: z.boolean(),
  accessListId: IdSchema.nullable(),
  advancedConfig: AdvancedConfig,
  enabled: z.boolean(),
};
function uniqueLocationPaths(locations: { path: string }[]): boolean {
  return new Set(locations.map((location) => location.path)).size === locations.length;
}
export const proxyHostFields = { ...proxyFields, ...proxySecurityFields, ...proxyHealthFields };
export const ProxyHostInputSchema = z.strictObject({
  ...proxyFields, ...proxySecurityInputFields, ...proxyHealthInputFields,
  locations: z.array(LocationInputSchema).max(100).refine(uniqueLocationPaths, "Location paths must be unique"),
});
export const ProxyHostSchema = z.strictObject({
  ...proxyFields, ...proxySecurityFields, ...proxyHealthFields, ...resourceFields,
  locations: z.array(LocationSchema).max(100).refine(uniqueLocationPaths, "Location paths must be unique"),
});
const redirectionFields = {
  domainNames: DomainNames,
  forwardScheme: z.enum(["auto", "http", "https"]),
  forwardDomainName: ForwardHost,
  forwardHttpCode: z.union([z.literal(300), z.literal(301), z.literal(302), z.literal(303), z.literal(307), z.literal(308)]),
  preservePath: z.boolean(),
  ...tlsFields,
  blockExploits: z.boolean(),
  advancedConfig: AdvancedConfig,
  enabled: z.boolean(),
};
export const redirectionHostFields = { ...redirectionFields, ...hostSecurityFields };
export const RedirectionHostInputSchema = z.strictObject({ ...redirectionFields, ...hostSecurityInputFields });
export const RedirectionHostSchema = z.strictObject({ ...redirectionFields, ...hostSecurityFields, ...resourceFields });
const deadFields = {
  domainNames: DomainNames, ...tlsFields, advancedConfig: AdvancedConfig, enabled: z.boolean(),
};
export const deadHostFields = { ...deadFields, ...hostSecurityFields };
export const DeadHostInputSchema = z.strictObject({ ...deadFields, ...hostSecurityInputFields });
export const DeadHostSchema = z.strictObject({ ...deadFields, ...hostSecurityFields, ...resourceFields });
const streamFields = {
  incomingPort: Port,
  forwardingHost: ForwardHost,
  forwardingPort: Port,
  tcpForwarding: z.boolean(),
  udpForwarding: z.boolean(),
  enabled: z.boolean(),
};
function hasProtocol(value: { tcpForwarding: boolean; udpForwarding: boolean }): boolean {
  return value.tcpForwarding || value.udpForwarding;
}
const allowedSources = z.array(Cidr).max(100).transform((values) => [...new Set(values)]);
const streamSecurityFields = { allowedSources, crowdsecBans: z.boolean(), geoMode: GeoModeSchema, geoCountries: CountryCodes };
const streamSecurityInputFields = { allowedSources: allowedSources.default([]), crowdsecBans: z.boolean().default(true),
  geoMode: GeoModeSchema.default("off"), geoCountries: CountryCodes.default([]) };
export const streamHostFields = { ...streamFields, ...streamSecurityFields, ...streamHealthFields };
const hasGeoCountries = (value: { geoMode: string; geoCountries: string[] }) => value.geoMode === "off" || value.geoCountries.length > 0;
export const StreamInputSchema = z.strictObject({ ...streamFields, ...streamSecurityInputFields, ...streamHealthInputFields }).refine(hasProtocol, "Enable TCP, UDP, or both")
  .refine((value) => !value.healthCheck || value.tcpForwarding, { path: ["healthCheck"], message: "A health check needs TCP" })
  .refine(hasGeoCountries, { path: ["geoCountries"], message: "Geo mode requires at least one country" });
export const StreamSchema = z.strictObject({ ...streamFields, ...streamSecurityFields, ...streamHealthFields, ...resourceFields }).refine(hasProtocol, "Enable TCP, UDP, or both")
  .refine(hasGeoCountries, { path: ["geoCountries"], message: "Geo mode requires at least one country" });

export const AccessListAuthSchema = z.strictObject({ username: Username });
export const AccessListAuthInputSchema = z.strictObject({ username: Username, password: Password.optional() });
export const AccessListClientSchema = z.strictObject({ address: Cidr, directive: z.enum(["allow", "deny"]) });
const accessListFields = {
  name: Name,
  satisfyAny: z.boolean(),
  passAuth: z.boolean(),
  clients: z.array(AccessListClientSchema).max(1000),
};
function uniqueUsernames(items: { username: string }[]): boolean {
  return new Set(items.map((item) => item.username)).size === items.length;
}
export const AccessListInputSchema = z.strictObject({
  ...accessListFields,
  auth: z.array(AccessListAuthInputSchema).max(1000).refine(uniqueUsernames, "Basic-auth usernames must be unique"),
});
export const AccessListSchema = z.strictObject({
  ...accessListFields, ...resourceFields,
  auth: z.array(AccessListAuthSchema).max(1000).refine(uniqueUsernames, "Basic-auth usernames must be unique"),
});

export const DefaultSiteSettingSchema = z.discriminatedUnion("mode", [
  z.strictObject({ mode: z.literal("close_444") }),
  z.strictObject({ mode: z.literal("landing") }),
  z.strictObject({ mode: z.literal("not_found") }),
  z.strictObject({ mode: z.literal("redirect"), redirectUrl: HttpUrl }),
]);
const nginxSettings = z.strictObject({ defaultSite: DefaultSiteSettingSchema, publicHttpsPort: Port });
const acmeSettings = z.strictObject({
  email: Email.nullable(),
  directoryUrl: HttpUrl,
  caBundlePath: z.string().min(7).max(1024).refine((value) =>
    value.startsWith("/data/") && !/[^A-Za-z0-9._/-]/.test(value) &&
    value.split("/").slice(1).every((part) => part.length > 0 && part !== "." && part !== ".."),
  "CA bundle must be a file path under /data without traversal").nullable(),
  profile: z.string().min(1).max(100).regex(/^[A-Za-z0-9_-]+(?![\s\S])/).nullable(),
  keyType: KeyTypeSchema,
  tosAcceptedAt: TimestampSchema.nullable(),
});
export const SettingsSchema = z.strictObject({
  general: z.strictObject({ language: LanguageSchema }),
  nginx: nginxSettings, acme: acmeSettings, security: SecuritySettingsSchema,
  updates: UpdatesSettingsSchema, notifications: NotificationsSettingsSchema, logs: LogsSettingsSchema, mcp: McpSettingsSchema,
});
function nonempty(value: object): boolean { return Object.values(value).some((item) => item !== undefined); }
export const SettingsPatchSchema = z.strictObject({
  general: SettingsSchema.shape.general.partial().refine(nonempty, "Provide at least one general setting").optional(),
  nginx: nginxSettings.partial().refine(nonempty, "Provide at least one nginx setting").optional(),
  acme: acmeSettings.partial().refine(nonempty, "Provide at least one ACME setting").optional(),
  security: SecuritySettingsPatchSchema.optional(),
  updates: UpdatesSettingsPatchSchema.optional(),
  notifications: NotificationsSettingsPatchSchema.optional(),
  logs: LogsSettingsSchema.partial().refine(nonempty, "Provide at least one log setting").optional(),
  mcp: McpSettingsSchema.optional(),
}).refine(nonempty, "Provide at least one settings section");

export const NginxStatusSchema = z.strictObject({
  running: z.boolean(),
  pid: IdSchema.nullable(),
  restarts: z.number().int().nonnegative(),
  currentGeneration: IdSchema.nullable(),
  lastApply: ApplyResultSchema.nullable(),
  drift: z.strictObject({ detected: z.boolean(), files: z.array(z.string().min(1).max(1024)).max(10000) }),
});
export const GenerationSchema = z.strictObject({
  id: IdSchema,
  createdAt: TimestampSchema,
  trigger: z.string().min(1).max(256),
  actorType: ActorTypeSchema,
  actorId: IdSchema.nullable(),
  hash: z.string().length(64).max(64).regex(/^[a-f0-9]{64}(?![\s\S])/),
  status: z.enum(["applied", "rolled_back", "failed", "superseded"]),
  nginxTestOutput: OutputTextSchema.nullable(),
  error: OutputTextSchema.nullable(),
});
export const RenderedFilesSchema = z.strictObject({
  files: z.array(z.strictObject({ path: z.string().min(1).max(1024), content: z.string().max(8388608) })).max(10000),
});

export const ProxyHostPageSchema = pageSchema(ProxyHostSchema);
export const RedirectionHostPageSchema = pageSchema(RedirectionHostSchema);
export const DeadHostPageSchema = pageSchema(DeadHostSchema);
export const StreamPageSchema = pageSchema(StreamSchema);
export const AccessListPageSchema = pageSchema(AccessListSchema);
export const GenerationPageSchema = pageSchema(GenerationSchema);
export const ProxyHostMutationResponseSchema = mutationResponseSchema(ProxyHostSchema);
export const RedirectionHostMutationResponseSchema = mutationResponseSchema(RedirectionHostSchema);
export const DeadHostMutationResponseSchema = mutationResponseSchema(DeadHostSchema);
export const StreamMutationResponseSchema = mutationResponseSchema(StreamSchema);
export const AccessListMutationResponseSchema = mutationResponseSchema(AccessListSchema);
export const SettingsMutationResponseSchema = mutationResponseSchema(SettingsSchema);

export type LocationInput = z.infer<typeof LocationInputSchema>;
export type Location = z.infer<typeof LocationSchema>;
export type ProxyHostInput = z.infer<typeof ProxyHostInputSchema>;
export type ProxyHost = z.infer<typeof ProxyHostSchema>;
export type ProxyHostRecord = ProxyHost;
export type RedirectionHostInput = z.infer<typeof RedirectionHostInputSchema>;
export type RedirectionHost = z.infer<typeof RedirectionHostSchema>;
export type RedirectionHostRecord = RedirectionHost;
export type DeadHostInput = z.infer<typeof DeadHostInputSchema>;
export type DeadHost = z.infer<typeof DeadHostSchema>;
export type DeadHostRecord = DeadHost;
export type StreamInput = z.infer<typeof StreamInputSchema>;
export type Stream = z.infer<typeof StreamSchema>;
export type StreamRecord = Stream;
export type AccessListInput = z.infer<typeof AccessListInputSchema>;
export type AccessList = z.infer<typeof AccessListSchema>;
export type AccessListRecord = AccessList;
export type DefaultSiteSetting = z.infer<typeof DefaultSiteSettingSchema>;
export type Settings = z.infer<typeof SettingsSchema>;
export type SettingsPatch = z.infer<typeof SettingsPatchSchema>;
export type NginxStatus = z.infer<typeof NginxStatusSchema>;
export type EngineStatus = NginxStatus;
export type Generation = z.infer<typeof GenerationSchema>;
export type RenderedFiles = z.infer<typeof RenderedFilesSchema>;
