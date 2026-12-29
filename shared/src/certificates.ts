import { z } from "zod";
import { IdSchema, OutputTextSchema, TimestampSchema, mutationResponseSchema, pageSchema } from "./api";
import { DomainName, DomainNames, Name } from "./grammars";
import { KeyTypeSchema } from "./hosts";

export const CertificateProviderSchema = z.enum(["acme", "custom"]);
export const CertificateChallengeSchema = z.enum(["http-01", "dns-01"]);
export const CertificateKindSchema = z.enum(["server", "client_ca"]);
export const CertificateSchema = z.strictObject({
  id: IdSchema,
  name: Name,
  provider: CertificateProviderSchema,
  kind: CertificateKindSchema,
  challenge: CertificateChallengeSchema.nullable(),
  dnsCredentialId: IdSchema.nullable(),
  domainNames: z.array(DomainName).max(100).refine((names) => new Set(names).size === names.length, "Domain names must be unique"),
  keyType: KeyTypeSchema.nullable(),
  status: z.enum(["pending", "issued", "failed", "expired", "revoked"]),
  notBefore: TimestampSchema.nullable(),
  notAfter: TimestampSchema.nullable(),
  issuer: z.string().max(4096).nullable(),
  serial: z.string().max(256).nullable(),
  fingerprintSha256: z.string().length(64).max(64).regex(/^[a-fA-F0-9]{64}(?![\s\S])/).nullable(),
  lastError: OutputTextSchema.nullable(),
  lastAttemptAt: TimestampSchema.nullable(),
  nextRenewalCheckAt: TimestampSchema.nullable(),
  renewedAt: TimestampSchema.nullable(),
  ownerUserId: IdSchema,
  createdAt: TimestampSchema,
  updatedAt: TimestampSchema,
});

function pemSchema(privateKey: boolean) {
  return z.string().min(1).max(65536).refine((value) =>
    /^[\x00-\x7f]*$/.test(value) &&
    (privateKey
      ? /^-----BEGIN (?:PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\r?\n/.test(value)
      : /^-----BEGIN CERTIFICATE-----\r?\n/.test(value)),
  privateKey ? "Use an unencrypted PKCS#8, RSA, or EC PEM key, at most 64 KiB" : "Use a PEM certificate beginning with -----BEGIN CERTIFICATE----- on its own line, at most 64 KiB");
}
export const CertificatePemSchema = pemSchema(false);
export const PrivateKeyPemSchema = pemSchema(true);
export const AcmeCertificateRequestSchema = z.strictObject({
  provider: z.literal("acme"),
  kind: z.literal("server").optional(),
  challenge: CertificateChallengeSchema,
  dnsCredentialId: IdSchema.optional(),
  domainNames: DomainNames,
  keyType: KeyTypeSchema.optional(),
  name: Name,
}).superRefine((value, context) => {
  if (value.challenge === "dns-01" && value.dnsCredentialId === undefined) {
    context.addIssue({ code: "custom", path: ["dnsCredentialId"], message: "DNS-01 requires a DNS credential" });
  }
  if (value.challenge === "http-01" && value.dnsCredentialId !== undefined) {
    context.addIssue({ code: "custom", path: ["dnsCredentialId"], message: "HTTP-01 does not use a DNS credential" });
  }
});
export const CustomCertificateRequestSchema = z.strictObject({
  provider: z.literal("custom"),
  kind: z.literal("server").optional(),
  name: Name,
  certificatePem: CertificatePemSchema,
  privateKeyPem: PrivateKeyPemSchema,
  chainPem: CertificatePemSchema.optional(),
});
export const ClientCaPemSchema = CertificatePemSchema.refine((value) => {
  let remaining = value;
  let count = 0;
  const begin = "-----BEGIN CERTIFICATE-----";
  const end = "-----END CERTIFICATE-----";
  while (remaining.length > 0) {
    if (++count > 20 || !remaining.startsWith(begin)) return false;
    const boundary = remaining.indexOf(end, begin.length);
    if (boundary < 0) return false;
    const body = remaining.slice(begin.length, boundary);
    if (!/^\r?\n[A-Za-z0-9+/=\r\n]+(?![\s\S])/.test(body) || !/[A-Za-z0-9+/=]/.test(body)) return false;
    remaining = remaining.slice(boundary + end.length).replace(/^[\r\n]+/, "");
  }
  return count > 0;
}, "Use 1–20 PEM certificate blocks only, without a private key or other PEM material");
export const ClientCaCertificateRequestSchema = z.strictObject({
  provider: z.literal("custom"), kind: z.literal("client_ca"), name: Name,
  certificatePem: ClientCaPemSchema, chainPem: ClientCaPemSchema.optional(),
});
export const CertificateRequestSchema = z.discriminatedUnion("provider", [
  AcmeCertificateRequestSchema,
  z.discriminatedUnion("kind", [CustomCertificateRequestSchema, ClientCaCertificateRequestSchema]),
]);
export const CertificateUpdateSchema = z.strictObject({ name: Name });
export const DnsCredentialSchema = z.strictObject({
  id: IdSchema,
  name: Name,
  provider: z.literal("cloudflare"),
  ownerUserId: IdSchema,
  createdAt: TimestampSchema,
  updatedAt: TimestampSchema,
});
export const DnsCredentialInputSchema = z.strictObject({
  name: Name,
  provider: z.literal("cloudflare"),
  apiToken: z.string().min(1).max(4096).refine((value) => !/[\s\p{Cc}]/u.test(value)),
});
export const DnsCredentialTestResultSchema = z.strictObject({ success: z.boolean(), message: z.string().max(4096) });
export const CertificateDownloadSchema = CertificatePemSchema;
export const CertificatePageSchema = pageSchema(CertificateSchema);
export const DnsCredentialPageSchema = pageSchema(DnsCredentialSchema);
export const CertificateMutationResponseSchema = mutationResponseSchema(CertificateSchema);

export type Certificate = z.infer<typeof CertificateSchema>;
export type CertificateKind = z.infer<typeof CertificateKindSchema>;
export type ClientCaCertificateRequest = z.infer<typeof ClientCaCertificateRequestSchema>;
export type CertificateRequest = z.infer<typeof CertificateRequestSchema>;
export type CertificateUpdate = z.infer<typeof CertificateUpdateSchema>;
export type DnsCredential = z.infer<typeof DnsCredentialSchema>;
export type DnsCredentialInput = z.infer<typeof DnsCredentialInputSchema>;
export type DnsCredentialTestResult = z.infer<typeof DnsCredentialTestResultSchema>;
