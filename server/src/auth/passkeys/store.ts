import { IdSchema, PasskeySchema, PasskeyTransportSchema, TimestampSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../../adapters/sqlite";
import { iso, notFound } from "../common";

const Row = z.strictObject({
  id: IdSchema, user_id: IdSchema, credential_id: z.string().min(1).max(2048), public_key: z.string().min(1),
  counter: z.number().int().min(0).max(4294967295), transports: z.string(), name: z.string(),
  created_at: TimestampSchema, last_used_at: TimestampSchema.nullable(),
});
export type PasskeyRow = z.infer<typeof Row>;
export const transportsFor = (row: PasskeyRow) => z.array(PasskeyTransportSchema).parse(JSON.parse(row.transports) as unknown);
export const publicPasskey = (row: PasskeyRow) => PasskeySchema.parse({ id: row.id, name: row.name,
  transports: transportsFor(row), createdAt: row.created_at, lastUsedAt: row.last_used_at });
export function createPasskeyStore(db: DatabaseConnection, now: () => number) {
  const parse = (row: unknown) => row ? Row.parse(row) : undefined;
  const list = (userId: number) => z.array(Row).parse(db.query("SELECT * FROM passkeys WHERE user_id = ? ORDER BY id", [userId]));
  return {
    list,
    byCredential: (id: string) => parse(db.query("SELECT * FROM passkeys WHERE credential_id = ?", [id])[0]),
    personal(id: number, userId: number) {
      const row = parse(db.query("SELECT * FROM passkeys WHERE id = ? AND user_id = ?", [id, userId])[0]);
      if (!row) throw notFound(); return row;
    },
    insert(userId: number, credential: { id: string; publicKey: Uint8Array; counter: number }, transports: string[]) {
      return Row.parse(db.query(`INSERT INTO passkeys (user_id, credential_id, public_key, counter, transports, name, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`, [userId, credential.id, Buffer.from(credential.publicKey).toString("base64url"),
        credential.counter, JSON.stringify(transports), "Passkey", iso(now())])[0]);
    },
  };
}
