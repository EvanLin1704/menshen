import { z } from "zod";
import { LanguageSchema } from "./i18n/language";
import { IdSchema, JsonValueSchema, OpaqueCodeSchema, PageQuerySchema, TimestampSchema, pageSchema } from "./api";
import { Email, IpAddress, Name, Password, RecoveryCode, TotpCode } from "./grammars";

export const RoleSchema = z.enum(["admin", "operator", "viewer"]);
export const ActorTypeSchema = z.enum(["user", "api_token", "system"]);
export const UserSchema = z.strictObject({
  id: IdSchema,
  email: Email,
  name: Name,
  role: RoleSchema,
  isDisabled: z.boolean(),
  totpEnabled: z.boolean(),
  totpConfirmedAt: TimestampSchema.nullable(),
  lastLoginAt: TimestampSchema.nullable(),
  createdAt: TimestampSchema,
  updatedAt: TimestampSchema,
});
export const UserCreateSchema = z.strictObject({
  email: Email, name: Name, password: Password, role: RoleSchema, isDisabled: z.boolean().default(false),
});
export const UserUpdateSchema = z.strictObject({
  email: Email.optional(), name: Name.optional(), role: RoleSchema.optional(), isDisabled: z.boolean().optional(),
}).refine((value) => Object.values(value).some((item) => item !== undefined), "Provide at least one user field");
export const SetupStatusSchema = z.strictObject({ required: z.boolean() });
export const SetupRequestSchema = z.strictObject({ email: Email, name: Name, password: Password, language: LanguageSchema.optional() });
export const LoginRequestSchema = z.strictObject({ email: Email, password: Password });
export const SessionInfoSchema = z.strictObject({
  user: UserSchema, csrfToken: OpaqueCodeSchema, expiresAt: TimestampSchema, totpEnabled: z.boolean(),
  language: LanguageSchema,
});
export const LoginResponseSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("session"), session: SessionInfoSchema }),
  z.strictObject({ kind: z.literal("totp"), challengeId: OpaqueCodeSchema }),
]);
export const TotpVerifyRequestSchema = z.union([
  z.strictObject({ challengeId: OpaqueCodeSchema, code: TotpCode }),
  z.strictObject({ challengeId: OpaqueCodeSchema, recoveryCode: RecoveryCode }),
]);
export const PasswordChangeSchema = z.strictObject({ currentPassword: Password, newPassword: Password });
export const TotpEnrollResponseSchema = z.strictObject({
  secret: z.string().length(32).max(32).regex(/^[A-Z2-7]+(?![\s\S])/),
  otpauthUrl: z.string().min(1).max(2048).refine((value) => {
    if (/[\s\p{Cc}]/u.test(value)) return false;
    try {
      const url = new URL(value);
      return url.protocol === "otpauth:" && url.hostname === "totp" && url.pathname.length > 1;
    } catch { return false; }
  }),
});
export const TotpConfirmSchema = z.strictObject({ code: TotpCode });
export const TotpConfirmResponseSchema = z.strictObject({
  recoveryCodes: z.array(RecoveryCode).length(10).max(10)
    .refine((codes) => new Set(codes).size === codes.length, "Recovery codes must be unique"),
});
export const TotpDisableSchema = z.strictObject({ password: Password, code: TotpCode });

export const TokenScopesSchema = z.array(z.enum(["read", "write", "mcp", "mcp_propose"])).min(1).max(2)
  .refine((scopes) => new Set(scopes).size === scopes.length, "Token scopes must be unique")
  .refine((scopes) => !scopes.includes("mcp") || scopes.every((scope) => scope === "mcp" || scope === "mcp_propose"), "The mcp scope cannot be combined with read or write")
  .refine((scopes) => !scopes.includes("mcp_propose") || scopes.includes("mcp"), "The mcp_propose scope requires the mcp scope");
export const ApiTokenSchema = z.strictObject({
  id: IdSchema,
  name: Name,
  prefix: z.string().length(12).max(12).regex(/^npc_[A-Za-z0-9]{8}(?![\s\S])/),
  scopes: TokenScopesSchema,
  expiresAt: TimestampSchema,
  lastUsedAt: TimestampSchema.nullable(),
  createdAt: TimestampSchema,
});
export const ApiTokenCreateSchema = z.strictObject({
  name: Name,
  scopes: TokenScopesSchema,
  expiresAt: TimestampSchema.refine((value) => {
    const now = Date.now();
    const expires = Date.parse(value);
    return expires > now && expires <= now + 365 * 24 * 60 * 60 * 1000;
  }, "Token expiry must be in the future and at most 365 days ahead"),
});
export const ApiTokenCreatedSchema = ApiTokenSchema.extend({ token: z.string().length(44).max(44).regex(/^npc_[A-Za-z0-9]{40}$/) });

export const AuditEntrySchema = z.strictObject({
  id: IdSchema,
  ts: TimestampSchema,
  actorType: ActorTypeSchema,
  actorId: IdSchema.nullable(),
  actorLabel: z.string().min(1).max(256),
  action: z.string().min(1).max(100),
  objectType: z.string().min(1).max(100),
  objectId: IdSchema.nullable(),
  summary: z.string().max(4096),
  diff: JsonValueSchema.nullable(),
  ip: IpAddress.nullable(),
  requestId: z.string().min(1).max(256).nullable(),
});
export const AuditQuerySchema = PageQuerySchema.extend({
  actor: z.string().min(1).max(256).optional(),
  objectType: z.string().min(1).max(100).optional(),
  action: z.string().min(1).max(100).optional(),
  from: TimestampSchema.optional(),
  to: TimestampSchema.optional(),
}).refine((value) => !value.from || !value.to || Date.parse(value.from) <= Date.parse(value.to), "from must be at or before to");
export const UserPageSchema = pageSchema(UserSchema);
export const ApiTokenPageSchema = pageSchema(ApiTokenSchema);
export const AuditPageSchema = pageSchema(AuditEntrySchema);

export type Role = z.infer<typeof RoleSchema>;
export type User = z.infer<typeof UserSchema>;
export type UserCreate = z.infer<typeof UserCreateSchema>;
export type UserUpdate = z.infer<typeof UserUpdateSchema>;
export type SessionInfo = z.infer<typeof SessionInfoSchema>;
export type LoginResponse = z.infer<typeof LoginResponseSchema>;
export type ApiToken = z.infer<typeof ApiTokenSchema>;
export type ApiTokenCreate = z.infer<typeof ApiTokenCreateSchema>;
export type ApiTokenCreated = z.infer<typeof ApiTokenCreatedSchema>;
export type AuditEntry = z.infer<typeof AuditEntrySchema>;
export type AuditQuery = z.infer<typeof AuditQuerySchema>;
export type SetupStatus = z.infer<typeof SetupStatusSchema>;
export type SetupRequest = z.infer<typeof SetupRequestSchema>;
export type LoginRequest = z.infer<typeof LoginRequestSchema>;
export type TotpVerifyRequest = z.infer<typeof TotpVerifyRequestSchema>;
export type PasswordChange = z.infer<typeof PasswordChangeSchema>;
export type TotpEnrollResponse = z.infer<typeof TotpEnrollResponseSchema>;
export type TotpConfirm = z.infer<typeof TotpConfirmSchema>;
export type TotpConfirmResponse = z.infer<typeof TotpConfirmResponseSchema>;
export type TotpDisable = z.infer<typeof TotpDisableSchema>;
