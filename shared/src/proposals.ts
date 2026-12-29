import { z } from "zod";
import { IdParamsSchema, IdSchema, PageQuerySchema, TimestampSchema, pageSchema } from "./api";
import { CertificateChallengeSchema } from "./certificates";
import { Cidr, DomainNames } from "./grammars";
import { ForwardSchemeSchema, KeyTypeSchema, LocationInputSchema, deadHostFields, proxyHostFields, redirectionHostFields, streamHostFields } from "./hosts";
import { UpdatesSettingsSchema } from "./intel";
import { LogsSettingsSchema } from "./logs";
import { SecuritySettingsSchema, WafExclusionInputSchema } from "./security";

export const PROPOSAL_LIMIT = 20;
export const PROPOSAL_HOURS = 24;
const plainText = (maximum: number) => z.string().trim().max(maximum).refine((value) => !/[^\P{C}\n]/u.test(value), "Use plain text without control or invisible characters");
const nonempty = (value: object) => Object.values(value).some((item) => item !== undefined);
export const ProposalOperationNumberSchema = z.number().int().min(1).max(PROPOSAL_LIMIT);
const operationReference = z.strictObject({ operation: ProposalOperationNumberSchema.describe("Number of an earlier request_certificate operation in this proposal, counted from 1.") });
const certificateId = z.union([IdSchema, operationReference]).nullable()
  .describe("Certificate id, or {operation: n} for a certificate requested earlier in this proposal, or null for none.");
const locations = z.array(LocationInputSchema.omit({ advancedConfig: true })).max(100)
  .refine((items) => new Set(items.map((item) => item.path)).size === items.length, "Location paths must be unique")
  .describe("The complete list of path rules; a rule that is left out is removed.");

const geoCountries = z.array(z.string().regex(/^[A-Z]{2}$/)).max(250).describe("ISO 3166-1 alpha-2 country codes.");
const notProposable = { advancedConfig: true, customCsp: true } as const;
const proxy = z.strictObject(proxyHostFields).omit({ ...notProposable, blockExploits: true, forwardAuthUrl: true, clientCaCertificateId: true, proxyProtocolOut: true })
  .extend({ certificateId, locations, geoCountries });
const redirection = z.strictObject(redirectionHostFields).omit({ ...notProposable, blockExploits: true }).extend({ certificateId, geoCountries });
const dead = z.strictObject(deadHostFields).omit(notProposable).extend({ certificateId, geoCountries });
const stream = z.strictObject(streamHostFields).extend({ geoCountries });
const required = { domainNames: DomainNames };
const changes = <T extends z.ZodRawShape>(schema: z.ZodObject<T>) => schema.partial().refine(nonempty, "Change at least one field");

export const ProposalHostKindSchema = z.enum(["proxy", "redirection", "dead", "stream"]);
const hostReference = { kind: ProposalHostKindSchema, id: IdSchema };
export const ProposalSettingsSchema = z.strictObject({
  security: SecuritySettingsSchema.pick({ paranoiaLevel: true, appsecFailureAction: true, appsecBodyLimitBytes: true }).partial().refine(nonempty).optional(),
  accessLog: LogsSettingsSchema.partial().refine(nonempty).optional(),
  autoUpdate: UpdatesSettingsSchema.shape.autoApply.extend({ ipsRules: z.boolean() }).partial().refine(nonempty).optional(),
}).refine(nonempty, "Change at least one setting");

export const ProposalOperationSchema = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("create_proxy_host"), host: proxy.partial().extend({ ...required, forwardScheme: ForwardSchemeSchema,
    forwardHost: proxyHostFields.forwardHost, forwardPort: proxyHostFields.forwardPort }) }),
  z.strictObject({ type: z.literal("create_redirection_host"), host: redirection.partial().extend({ ...required, forwardDomainName: redirectionHostFields.forwardDomainName }) }),
  z.strictObject({ type: z.literal("create_dead_host"), host: dead.partial().extend(required) }),
  z.strictObject({ type: z.literal("create_stream"), host: stream.partial().extend({ incomingPort: streamHostFields.incomingPort,
    forwardingHost: streamHostFields.forwardingHost, forwardingPort: streamHostFields.forwardingPort }) }),
  z.strictObject({ type: z.literal("update_proxy_host"), id: IdSchema, changes: changes(proxy) }),
  z.strictObject({ type: z.literal("update_redirection_host"), id: IdSchema, changes: changes(redirection) }),
  z.strictObject({ type: z.literal("update_dead_host"), id: IdSchema, changes: changes(dead) }),
  z.strictObject({ type: z.literal("update_stream"), id: IdSchema, changes: changes(stream) }),
  z.strictObject({ type: z.literal("set_host_enabled"), ...hostReference, enabled: z.boolean() }),
  z.strictObject({ type: z.literal("delete_host"), ...hostReference }),
  z.strictObject({ type: z.literal("add_waf_exclusion"), proxyHostId: IdSchema, exclusion: z.discriminatedUnion("kind", [
    WafExclusionInputSchema.options[0].omit({ note: true }), WafExclusionInputSchema.options[1].omit({ note: true }),
    WafExclusionInputSchema.options[2].omit({ note: true }), WafExclusionInputSchema.options[3].omit({ note: true })]) }),
  z.strictObject({ type: z.literal("remove_waf_exclusion"), proxyHostId: IdSchema, exclusionId: IdSchema }),
  z.strictObject({ type: z.literal("update_settings"), settings: ProposalSettingsSchema }),
  z.strictObject({ type: z.literal("unban"), address: Cidr }),
  z.strictObject({ type: z.literal("request_certificate"), domainNames: DomainNames, challenge: CertificateChallengeSchema,
    dnsCredentialId: IdSchema.optional(), keyType: KeyTypeSchema.optional() }),
]);
export const ProposalInputSchema = z.strictObject({
  title: plainText(120).pipe(z.string().min(1)).describe("One line for the administrator: what this proposal is for."),
  reason: plainText(2000).describe("Why, in plain text. The administrator sees it as your explanation, not as a fact."),
  operations: z.array(ProposalOperationSchema).min(1).max(PROPOSAL_LIMIT).describe("Carried out in this order, all or nothing."),
});

export const ProposalStatusSchema = z.enum(["pending", "applying", "applied", "failed", "rejected", "cancelled", "expired", "outdated"]);
export const ProposalRiskSchema = z.enum(["deletes", "waf_off", "waf_weaker", "access_opened", "encryption_weaker", "destination_changed", "service_exposed",
  "service_stopped", "ban_lifted", "logs_reduced", "updates_off", "fail_open"]);
export const ProposalFieldNameSchema = z.enum(["domainNames", "forwardScheme", "forwardHost", "forwardPort", "forwardDomainName", "forwardHttpCode", "preservePath",
  "certificateId", "sslForced", "http3", "hstsEnabled", "hstsSubdomains", "hstsPreload", "allowWebsocketUpgrade", "cachingEnabled", "accessListId", "enabled",
  "wafMode", "wafRemediation", "wafBodyInspection", "wafParanoiaLevel", "wafDisabledCategories", "wafAnomalyThreshold", "headerPreset", "geoMode", "geoCountries",
  "rateLimitPreset", "locations", "incomingPort", "forwardingHost", "forwardingPort", "tcpForwarding", "udpForwarding", "allowedSources", "crowdsecBans", "healthCheck", "healthCheckPath",
  "ruleId", "ruleName", "path", "target", "paranoiaLevel", "appsecFailureAction", "appsecBodyLimitBytes", "logEnabled", "logRetentionDays", "logMaxTotalMiB",
  "autoUpdateHubRules", "autoUpdateGeoip", "autoUpdateCloudflare", "autoUpdateIpsRules", "address", "challenge", "dnsCredentialId", "keyType"]);
export const ProposalValueSchema = z.union([z.string().max(4000), z.number(), z.boolean(), z.null(), z.array(z.string().max(2000)).max(1000),
  z.strictObject({ operation: ProposalOperationNumberSchema }), z.strictObject({ id: IdSchema, name: z.string().max(253) })]);
export const ProposalFieldSchema = z.strictObject({ name: ProposalFieldNameSchema, before: ProposalValueSchema, after: ProposalValueSchema, risk: ProposalRiskSchema.nullable() });
export const ProposalChangeSchema = z.strictObject({
  operation: ProposalOperationNumberSchema, type: z.enum(ProposalOperationSchema.options.map((option) => option.shape.type.value)),
  subject: z.strictObject({ kind: z.enum([...ProposalHostKindSchema.options, "certificate", "address", "settings"]), id: IdSchema.nullable(), name: z.string().max(253) }),
  fields: z.array(ProposalFieldSchema).max(60), risks: z.array(ProposalRiskSchema).max(12), keepsAdvancedConfig: z.boolean(),
});
export const ProposalFailureSchema = z.strictObject({
  code: z.enum(["certificate_failed", "operation_rejected", "nginx_rejected", "apply_failed", "unban_failed", "not_authorized", "interrupted"]),
  operation: ProposalOperationNumberSchema.nullable(), saved: z.boolean(), message: z.string().max(4000),
});
const summaryFields = {
  id: IdSchema, status: ProposalStatusSchema, title: z.string().min(1).max(120), tokenName: z.string().min(1).max(200),
  createdAt: TimestampSchema, expiresAt: TimestampSchema, decidedAt: TimestampSchema.nullable(), decidedBy: z.string().max(256).nullable(), finishedAt: TimestampSchema.nullable(),
};
export const ProposalSummarySchema = z.strictObject({ ...summaryFields, operationCount: ProposalOperationNumberSchema, risks: z.array(ProposalRiskSchema).max(12) });
export const ProposalSchema = z.strictObject({ ...summaryFields, reason: z.string().max(2000), changes: z.array(ProposalChangeSchema).min(1).max(PROPOSAL_LIMIT),
  failure: ProposalFailureSchema.nullable() });
export const ProposalPageSchema = pageSchema(ProposalSummarySchema);
export const ProposalQuerySchema = PageQuerySchema.extend({ status: ProposalStatusSchema.optional() });
export const ProposalParamsSchema = IdParamsSchema;

export type ProposalInput = z.infer<typeof ProposalInputSchema>;
export type ProposalOperation = z.infer<typeof ProposalOperationSchema>;
export type ProposalStatus = z.infer<typeof ProposalStatusSchema>;
export type ProposalRisk = z.infer<typeof ProposalRiskSchema>;
export type ProposalFieldName = z.infer<typeof ProposalFieldNameSchema>;
export type ProposalValue = z.infer<typeof ProposalValueSchema>;
export type ProposalField = z.infer<typeof ProposalFieldSchema>;
export type ProposalChange = z.infer<typeof ProposalChangeSchema>;
export type ProposalFailure = z.infer<typeof ProposalFailureSchema>;
export type ProposalSummary = z.infer<typeof ProposalSummarySchema>;
export type Proposal = z.infer<typeof ProposalSchema>;
