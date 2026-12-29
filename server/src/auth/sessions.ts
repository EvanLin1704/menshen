import { IdSchema, IpAddress, TimestampSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { constantEqual, iso, opaque, sha256 } from "./common";

export const IDLE_MS = 12 * 60 * 60 * 1000;
export const ABSOLUTE_MS = 7 * 24 * 60 * 60 * 1000;
export const CHALLENGE_MS = 5 * 60 * 1000;
const SessionId = z.string().regex(/^[a-f0-9]{64}$/);
const SessionSecret = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
export const SessionRowSchema = z.strictObject({
  id: SessionId, user_id: IdSchema, csrf_token: SessionSecret,
  totp_pending: z.union([z.literal(0), z.literal(1)]), created_at: TimestampSchema,
  last_seen_at: TimestampSchema, expires_at: TimestampSchema, ip: IpAddress.nullable(),
  user_agent: z.string().max(1024).nullable(), revoked_at: TimestampSchema.nullable(),
});
export type SessionRow = z.infer<typeof SessionRowSchema>;
export function createSessions(db: DatabaseConnection, now: () => number) {
  const get = (id: string): SessionRow | undefined => {
    if (!SessionId.safeParse(id).success) return undefined;
    const row = db.query("SELECT * FROM sessions WHERE id = ?", [id])[0];
    if (!row) return undefined;
    const session = SessionRowSchema.parse(row);
    if (!constantEqual(id, session.id) || session.revoked_at || now() >= Date.parse(session.expires_at) ||
      now() - Date.parse(session.last_seen_at) >= IDLE_MS) return undefined;
    return session;
  };
  const revoke = (id: string): void => { db.execute("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", [iso(now()), SessionId.parse(id)]); };
  return {
    get,
    create(userId: number, meta: { ip: string; userAgent?: string }, pending = false) {
      const secret = opaque(), time = now();
      const row = SessionRowSchema.parse({ id: sha256(secret), user_id: userId, csrf_token: opaque(),
        totp_pending: Number(pending), created_at: iso(time), last_seen_at: iso(time),
        expires_at: iso(time + (pending ? CHALLENGE_MS : ABSOLUTE_MS)),
        ip: meta.ip, user_agent: meta.userAgent?.slice(0, 1024) ?? null, revoked_at: null });
      db.execute(`INSERT INTO sessions (id, user_id, csrf_token, totp_pending, created_at, last_seen_at, expires_at, ip, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, [row.id, row.user_id, row.csrf_token, row.totp_pending,
        row.created_at, row.last_seen_at, row.expires_at, row.ip, row.user_agent]);
      return { secret, row };
    },
    resolve(secret: string, activity = true): SessionRow | undefined {
      if (!SessionSecret.safeParse(secret).success) return undefined;
      const row = get(sha256(secret));
      if (!row || row.totp_pending) return undefined;
      if (activity && now() - Date.parse(row.last_seen_at) >= 60000) {
        db.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", [iso(now()), row.id]);
      }
      return row;
    },
    challenge(id: string): SessionRow | undefined { const row = get(id); return row?.totp_pending ? row : undefined; },
    consumeChallenge(id: string): void { db.execute("DELETE FROM sessions WHERE id = ? AND totp_pending = 1", [SessionId.parse(id)]); },
    revoke,
    revokeSecret(secret: string): void { if (SessionSecret.safeParse(secret).success) revoke(sha256(secret)); },
    revokeAllForUser(userId: number, exceptId?: string): void {
      db.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND (? IS NULL OR id != ?)",
        [iso(now()), IdSchema.parse(userId), exceptId ?? null, exceptId ?? null]);
    },
  };
}
export type Sessions = ReturnType<typeof createSessions>;
