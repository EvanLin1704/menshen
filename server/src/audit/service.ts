import { AuditEntrySchema, AuditQuerySchema, IdSchema, JsonValueSchema, z } from "@npc/shared";
import type { AuditQuery, JsonValue } from "@npc/shared";
import type { DatabaseConnection, SqlValue } from "../adapters/sqlite";
import { PrincipalSchema, iso } from "../auth";
import type { AuditRecord, AuditService } from "../auth";

const secretKey = /token|password|secret|key|authorization|cookie|otp/i;
export function redact(value: unknown, depth = 0, seen = new WeakSet<object>()): JsonValue {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") return value.slice(0, 65536);
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value !== "object") return null;
  if (seen.has(value)) return "[Circular]";
  if (depth >= 8) return "[Truncated]";
  seen.add(value);
  if (Array.isArray(value)) return value.slice(0, 1000).map((v: unknown) => redact(v, depth + 1, seen));
  return Object.fromEntries(Object.entries(value).slice(0, 1000).map(([key, item]) =>
    [key.slice(0, 100), secretKey.test(key) ? "[REDACTED]" : redact(item, depth + 1, seen)]));
}
const RecordSchema = z.strictObject({
  actor: PrincipalSchema, action: AuditEntrySchema.shape.action, objectType: AuditEntrySchema.shape.objectType,
  objectId: IdSchema.optional(), summary: AuditEntrySchema.shape.summary, diff: z.unknown().optional(),
  ip: AuditEntrySchema.shape.ip.unwrap().optional(), requestId: AuditEntrySchema.shape.requestId.unwrap().optional(),
});
const countSchema = z.strictObject({ total: z.number().int().nonnegative() });
export function createAuditService(db: DatabaseConnection, now: () => number): AuditService & { list(query: AuditQuery): unknown } {
  return {
    record(entry: AuditRecord): void {
      const data = RecordSchema.parse(entry);
      const diff = data.diff === undefined ? null : JsonValueSchema.parse(redact(data.diff));
      db.execute(`INSERT INTO audit_log (ts, actor_type, actor_id, actor_label, action, object_type, object_id, summary, diff, ip, request_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, [iso(now()), data.actor.kind, data.actor.userId ?? null,
        data.actor.label, data.action, data.objectType, data.objectId ?? null, data.summary,
        diff === null ? null : JSON.stringify(diff), data.ip ?? null, data.requestId ?? null]);
    },
    list(value) {
      const data = AuditQuerySchema.parse(value), clauses: string[] = [], values: SqlValue[] = [];
      if (data.actor !== undefined) { clauses.push("actor_label = ?"); values.push(data.actor); }
      if (data.objectType !== undefined) { clauses.push("object_type = ?"); values.push(data.objectType); }
      if (data.action !== undefined) { clauses.push("action = ?"); values.push(data.action); }
      if (data.from !== undefined) { clauses.push("ts >= ?"); values.push(iso(Date.parse(data.from))); }
      if (data.to !== undefined) { clauses.push("ts <= ?"); values.push(iso(Date.parse(data.to))); }
      const where = clauses.length ? ` WHERE ${clauses.join(" AND ")}` : "";
      const { total } = countSchema.parse(db.query(`SELECT count(*) AS total FROM audit_log${where}`, values)[0]);
      const rows = db.query(`SELECT id, ts, actor_type AS actorType, actor_id AS actorId, actor_label AS actorLabel,
        action, object_type AS objectType, object_id AS objectId, summary, diff, ip, request_id AS requestId
        FROM audit_log${where} ORDER BY id DESC LIMIT ? OFFSET ?`, [...values, data.perPage, (data.page - 1) * data.perPage]);
      const items = rows.map((row) => AuditEntrySchema.parse({ ...row,
        diff: row.diff === null ? null : JSON.parse(z.string().parse(row.diff)) as unknown }));
      return { items, total, page: data.page, perPage: data.perPage };
    },
  };
}
