import { OutboxPageSchema, OutboxQuerySchema, OutboxRowSchema, SeveritySchema, z } from "@npc/shared";
import type { Event, OutboxRow } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SqlValue } from "../adapters/sqlite";
import { ApiError } from "../hosts/http";
import type { NotifyClock } from "./common";
import { atomic, DeliveryError, deliveryError, parse } from "./common";
import { deliverySeverity } from "./render";
import type { Rendered } from "./render";

export const MessagePayloadSchema = z.strictObject({ kind: z.literal("message"), severity: SeveritySchema,
  rendered: z.strictObject({ subject: z.string(), text: z.string(), html: z.string() }), test: z.boolean(), retryStartedAt: z.string().optional() });
export type MessagePayload = z.infer<typeof MessagePayloadSchema>;
const Row = z.object({ id: z.number(), channel_id: z.number(), event_id: z.number().nullable(), digest_id: z.number().nullable(),
  dedupe_key: z.string(), payload: z.string(), attempts: z.number(), next_attempt_at: z.string().nullable(), status: z.enum(["queued", "sent", "failed"]),
  last_error: z.string().nullable(), sent_at: z.string().nullable(), created_at: z.string() });
export type StoredRow = z.infer<typeof Row>;
function metadata(row: StoredRow): OutboxRow {
  return OutboxRowSchema.parse({ id: row.id, channelId: row.channel_id, eventId: row.event_id, digestId: row.digest_id,
    status: row.status, attempts: row.attempts, nextAttemptAt: row.next_attempt_at, lastError: row.last_error, sentAt: row.sent_at, createdAt: row.created_at });
}
export const backoffMs = (attempt: number): number => Math.min(60000 * 2 ** Math.max(0, attempt - 1), 3600000);
export function createOutbox(deps: { db: DatabaseConnection; clock: NotifyClock }) {
  const changed = new Set<() => void>();
  const completed = new Set<(row: OutboxRow) => void>();
  const notify = () => { for (const handler of changed) handler(); };
  const stored = (id: number) => {
    const row = Row.nullable().parse(deps.db.query("SELECT * FROM outbox WHERE id = ?", [id])[0] ?? null);
    if (!row) throw new ApiError(404, "not_found", "Notification delivery not found"); return row;
  };
  const get = (id: number) => metadata(stored(id));
  function insert(channelId: number, eventId: number | null, digestId: number | null, key: string, payload: object, at: Date | null) {
    deps.db.execute(`INSERT INTO outbox(channel_id, event_id, digest_id, dedupe_key, payload, next_attempt_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(dedupe_key) DO NOTHING`, [channelId, eventId, digestId, key, JSON.stringify(payload), at?.toISOString() ?? null, deps.clock.now().toISOString()]);
    const row = Row.parse(deps.db.query("SELECT * FROM outbox WHERE dedupe_key = ?", [key])[0]);
    notify(); return metadata(row);
  }
  const active = `o.status = 'queued' AND json_extract(o.payload, '$.kind') = 'message'
    AND (c.enabled = 1 OR json_extract(o.payload, '$.test') = 1)`;
  function settle(id: number, error?: unknown): OutboxRow {
    const row = stored(id); const now = deps.clock.now();
    const retry = z.object({ retryStartedAt: z.string().optional() }).parse(JSON.parse(row.payload) as unknown).retryStartedAt;
    const failed = row.attempts >= 20 || now.getTime() - Date.parse(retry ?? row.created_at) >= 86400000;
    const status = error === undefined ? "sent" : failed ? "failed" : "queued";
    const wait = Math.max(backoffMs(row.attempts), error instanceof DeliveryError ? error.retryAfterMs : 0);
    const next = status === "queued" ? new Date(now.getTime() + wait).toISOString() : null;
    const safeError = error === undefined ? null : deliveryError(error);
    const sentAt = status === "sent" ? now.toISOString() : null;
    atomic(deps.db, () => {
      deps.db.execute("UPDATE outbox SET status = ?, next_attempt_at = ?, last_error = ?, sent_at = ? WHERE id = ?", [status, next, safeError, sentAt, id]);
      if (row.digest_id !== null) deps.db.execute(`UPDATE outbox SET status = ?, next_attempt_at = ?, last_error = ?, sent_at = ?, attempts = ?
        WHERE digest_id = ? AND json_extract(payload, '$.kind') = 'digest-member'`, [status, next, safeError, sentAt, row.attempts, row.digest_id]);
    });
    const result = get(id); for (const handler of completed) handler(result); notify(); return result;
  }
  return { get, stored,
    exhausted(row: StoredRow) {
      const retry = z.object({ retryStartedAt: z.string().optional() }).parse(JSON.parse(row.payload) as unknown).retryStartedAt;
      return row.attempts >= 20 || (row.attempts > 0 && deps.clock.now().getTime() - Date.parse(retry ?? row.created_at) >= 86400000);
    },
    enqueue(channelId: number, event: Event, rendered: Rendered, at = deps.clock.now(), test = false) {
      return insert(channelId, event.id, null, `${channelId}:${event.key}`, { kind: "message", severity: deliverySeverity(event), rendered, test } satisfies MessagePayload, at);
    },
    markDigest(channelId: number, event: Event) { return insert(channelId, event.id, null, `${channelId}:${event.key}`, { kind: "pending" }, null); },
    enqueueDigest(channelId: number, digestId: number, rendered: Rendered, severity: MessagePayload["severity"]) {
      return insert(channelId, null, digestId, `${channelId}:digest:${digestId}`, { kind: "message", severity, rendered, test: false } satisfies MessagePayload, deps.clock.now());
    },
    list(value: unknown) {
      const q = parse(OutboxQuerySchema, value); const clauses: string[] = []; const params: SqlValue[] = [];
      if (q.channelId !== undefined) { clauses.push("channel_id = ?"); params.push(q.channelId); }
      if (q.status) { clauses.push("status = ?"); params.push(q.status); }
      const where = clauses.length ? ` WHERE ${clauses.join(" AND ")}` : "";
      const total = z.object({ total: z.number() }).parse(deps.db.query(`SELECT COUNT(*) AS total FROM outbox${where}`, params)[0]).total;
      const rows = Row.array().parse(deps.db.query(`SELECT * FROM outbox${where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, [...params, q.perPage, (q.page - 1) * q.perPage]));
      return OutboxPageSchema.parse({ page: q.page, perPage: q.perPage, items: rows.map(metadata), total });
    },
    dueChannels() {
      return z.array(z.object({ channel_id: z.number() })).parse(deps.db.query(`SELECT DISTINCT o.channel_id FROM outbox o JOIN notification_channels c ON c.id = o.channel_id
        WHERE ${active} AND o.next_attempt_at <= ?`, [deps.clock.now().toISOString()])).map((row) => row.channel_id);
    },
    next(channelId: number): StoredRow | null {
      return Row.nullable().parse(deps.db.query(`SELECT o.* FROM outbox o JOIN notification_channels c ON c.id = o.channel_id
        WHERE ${active} AND o.channel_id = ? AND o.next_attempt_at <= ? ORDER BY o.next_attempt_at, o.id LIMIT 1`, [channelId, deps.clock.now().toISOString()])[0] ?? null);
    },
    nextAt(excludeChannels: number[]): Date | null {
      const skip = excludeChannels.length ? ` AND o.channel_id NOT IN (${excludeChannels.map(() => "?").join(",")})` : "";
      const at = z.object({ at: z.string().nullable() }).parse(deps.db.query(`SELECT MIN(o.next_attempt_at) AS at FROM outbox o
        JOIN notification_channels c ON c.id = o.channel_id WHERE ${active}${skip}`, excludeChannels)[0]).at;
      return at === null ? null : new Date(at);
    },
    begin(id: number) { deps.db.execute("UPDATE outbox SET attempts = attempts + 1 WHERE id = ? AND status = 'queued'", [id]); },
    sent: (id: number) => settle(id), failed: (id: number, error: unknown) => settle(id, error ?? new DeliveryError("Notification delivery failed")),
    retry(id: number, audit: (item: OutboxRow) => void = () => {}) {
      const result = atomic(deps.db, () => {
        const row = stored(id);
        if (row.status === "sent") throw new ApiError(409, "conflict", "Only queued or failed deliveries can be retried");
        const at = deps.clock.now().toISOString();
        if (row.status === "queued") {
          deps.db.execute(`UPDATE outbox SET next_attempt_at = ? WHERE status = 'queued'
            AND (id = ? OR (digest_id IS NOT NULL AND digest_id = ?))`, [at, row.id, row.digest_id]);
          const item = get(id); audit(item); return item;
        }
        const root = row.digest_id === null ? row.id : z.object({ id: z.number() }).parse(deps.db.query(
          "SELECT id FROM outbox WHERE digest_id = ? AND json_extract(payload, '$.kind') = 'message'", [row.digest_id])[0]).id;
        deps.db.execute(`UPDATE outbox SET status = 'queued', attempts = 0, next_attempt_at = ?, last_error = NULL, sent_at = NULL, payload = json_set(payload, '$.retryStartedAt', ?)
          WHERE id = ? OR (digest_id IS NOT NULL AND digest_id = ?)`, [at, at, root, row.digest_id]);
        const item = get(id); audit(item); return item;
      }); notify(); return result;
    },
    prune() {
      deps.db.execute("DELETE FROM outbox WHERE created_at < ?", [new Date(deps.clock.now().getTime() - 30 * 86400000).toISOString()]);
    },
    wake: notify,
    subscribe(handler: () => void) { changed.add(handler); return () => { changed.delete(handler); }; },
    waitForAttempt(id: number, timeoutMs = 25000): Promise<{ ok: boolean; error: string | null }> {
      const current = get(id);
      if (current.attempts > 0 && (current.lastError !== null || current.status === "sent")) return Promise.resolve({ ok: current.status === "sent", error: current.lastError });
      return new Promise((resolve) => {
        const finish = (ok: boolean, error: string | null) => { cancel(); completed.delete(handler); resolve({ ok, error }); };
        const handler = (row: OutboxRow) => { if (row.id === id) finish(row.status === "sent", row.lastError); };
        const cancel = deps.clock.timer(() => finish(false, "Notification test timed out"), timeoutMs);
        completed.add(handler);
      });
    },
  };
}
export type Outbox = ReturnType<typeof createOutbox>;
