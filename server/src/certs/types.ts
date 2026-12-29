import { z, ActorTypeSchema, IdSchema, RoleSchema, TokenScopesSchema } from "@npc/shared";
import type { Certificate, Page } from "@npc/shared";

export const PrincipalSchema = z.strictObject({
  kind: ActorTypeSchema, userId: IdSchema.optional(), role: RoleSchema,
  tokenScopes: TokenScopesSchema.optional(), label: z.string().min(1).max(256),
});
export type Principal = z.infer<typeof PrincipalSchema>;
export interface CertificateLookup {
  exists(id: number): boolean;
  pathsFor(id: number): { fullchain: string; key: string } | undefined;
}
export interface CertificateReader { list(query: unknown, principal: Principal): Page<Certificate> }
export interface CertificateUsage { isInUse(certificateId: number): boolean }
export class CertificateError extends Error {
  constructor(readonly code: "validation" | "not_found" | "forbidden" | "conflict" | "unauthenticated", message: string) {
    super(message);
  }
}
export function authorize(input: unknown, write = false, owner?: number): Principal {
  const principal = PrincipalSchema.parse(input);
  if (principal.kind === "api_token" && !principal.tokenScopes?.includes(write ? "write" : "read")) {
    throw new CertificateError("forbidden", "Token scope does not allow this operation");
  }
  if (write && (principal.role === "viewer" ||
    (owner !== undefined && principal.role !== "admin" && principal.userId !== owner))) {
    throw new CertificateError("forbidden", "This operation requires resource ownership");
  }
  return principal;
}
export function ownerId(principal: Principal): number {
  if (principal.userId === undefined) throw new CertificateError("forbidden", "Creation requires a user identity");
  return principal.userId;
}
export const systemPrincipal: Principal = { kind: "system", role: "admin", label: "Certificate scheduler" };
export const DAY = 86_400_000;
