import { randomBytes } from "node:crypto";
import { ApiTokenCreateSchema, ApiTokenSchema, IdSchema, TimestampSchema, TokenScopesSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { constantEqual, input, iso, sha256 } from "./common";

export const tokenInputSchema = (now: () => number) => ApiTokenCreateSchema.extend({
  expiresAt: TimestampSchema.refine((value) => Date.parse(value) > now() && Date.parse(value) <= now() + 365 * 86400000,
    "Token expiry must be in the future and at most 365 days ahead"),
});
const TokenRowSchema = z.strictObject({
  id: IdSchema, user_id: IdSchema, name: ApiTokenSchema.shape.name, token_hash: z.string().regex(/^[a-f0-9]{64}$/),
  prefix: ApiTokenSchema.shape.prefix, scopes: z.string().transform((s) => JSON.parse(s) as unknown).pipe(TokenScopesSchema),
  expires_at: TimestampSchema, last_used_at: TimestampSchema.nullable(), created_at: TimestampSchema, revoked_at: TimestampSchema.nullable(),
});
export type TokenRow = z.infer<typeof TokenRowSchema>;
export const publicToken = (row: TokenRow) => ApiTokenSchema.parse({ id: row.id, name: row.name, prefix: row.prefix,
  scopes: row.scopes, expiresAt: row.expires_at, lastUsedAt: row.last_used_at, createdAt: row.created_at });
function generate(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let token = "npc_";
  while (token.length < 44) {
    for (const byte of randomBytes(64)) {
      if (byte < 248 && token.length < 44) token += alphabet.charAt(byte % 62);
    }
  }
  return token;
}
export function createApiTokens(db: DatabaseConnection, now: () => number) {
  const get = (id: number): TokenRow | undefined => {
    const row = db.query("SELECT * FROM api_tokens WHERE id = ?", [IdSchema.parse(id)])[0];
    return row ? TokenRowSchema.parse(row) : undefined;
  };
  return {
    get,
    isActive(id: number): boolean {
      const token = get(id);
      return !!token && token.revoked_at === null && now() < Date.parse(token.expires_at);
    },
    create(userId: number, value: unknown) {
      const data = input(tokenInputSchema(now), value), token = generate();
      const row = TokenRowSchema.parse(db.query(`INSERT INTO api_tokens (user_id, name, token_hash, prefix, scopes, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`, [IdSchema.parse(userId), data.name, sha256(token), token.slice(0, 12),
        JSON.stringify(data.scopes), iso(Date.parse(data.expiresAt)), iso(now())])[0]);
      return { ...publicToken(row), token };
    },
    resolve(token: string): TokenRow | undefined {
      if (!z.string().length(44).regex(/^npc_[A-Za-z0-9]{40}$/).safeParse(token).success) return undefined;
      const hash = sha256(token), result = db.query("SELECT * FROM api_tokens WHERE token_hash = ?", [hash])[0];
      if (!result) return undefined;
      const row = TokenRowSchema.parse(result);
      if (!constantEqual(hash, row.token_hash) || row.revoked_at || now() >= Date.parse(row.expires_at)) return undefined;
      if (row.last_used_at === null || now() - Date.parse(row.last_used_at) >= 60000) {
        db.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", [iso(now()), row.id]);
      }
      return row;
    },
    list(userId: number, limit: number, offset: number) {
      return z.array(TokenRowSchema).parse(db.query("SELECT * FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL ORDER BY id DESC LIMIT ? OFFSET ?", [userId, limit, offset])).map(publicToken);
    },
    revoke(id: number): void { db.execute("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", [iso(now()), IdSchema.parse(id)]); },
    revokeAllForUser(userId: number): void { db.execute("UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", [iso(now()), IdSchema.parse(userId)]); },
  };
}
export type ApiTokens = ReturnType<typeof createApiTokens>;
