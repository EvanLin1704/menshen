import { EventPageSchema, EventQuerySchema, EventSchema, defaultRouting, z } from "@npc/shared";
import type { Event, EventQuery, EventType, Severity } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import { page } from "../security/common";

export interface EventInput { type: EventType; severity: Severity; title: string; body?: string; data?: Record<string, unknown>; subject?: string }
export type EventHandler = (event: Event, fresh: boolean) => void;
export interface EventBus {
  emit(input: EventInput): Event;
  subscribe(handler: EventHandler): () => void;
  list(query: EventQuery): z.infer<typeof EventPageSchema>;
  get(id: number): Event | null;
}

const Row = z.object({ id: z.number().int(), type: z.string(), severity: z.string(), key: z.string(), title: z.string(), body: z.string(),
  data: z.string(), occurrences: z.number().int(), delivery: z.string(), created_at: z.string(), last_seen_at: z.string() });
const strip = (text: string, max: number) => text.replace(/[^\P{C}\n\t]/gu, "").slice(0, max);

export function eventKey(type: EventType, subject: string | undefined, at: Date): string {
  return `${type}:${strip(subject ?? "-", 120).replace(/\s+/g, " ")}:${at.toISOString().slice(0, 10)}`;
}

function toEvent(row: z.infer<typeof Row>): Event {
  let data: unknown = {};
  try { data = JSON.parse(row.data) as unknown; } catch { data = {}; }
  return EventSchema.parse({ id: row.id, type: row.type, severity: row.severity, key: row.key, title: row.title, body: row.body, data,
    occurrences: row.occurrences, delivery: row.delivery, createdAt: new Date(row.created_at).toISOString(), lastSeenAt: new Date(row.last_seen_at).toISOString() });
}

export function createEventBus(deps: { db: DatabaseConnection; now: () => Date; logger: Logger }): EventBus {
  const handlers = new Set<EventHandler>();
  const byKey = (key: string) => Row.array().parse(deps.db.query("SELECT * FROM events WHERE key = ?", [key]))[0];
  const bus: EventBus = {
    emit(input) {
      const at = deps.now(); const key = eventKey(input.type, input.subject, at);
      const title = strip(input.title, 200) || input.type; const body = strip(input.body ?? "", 4000);
      let data = JSON.stringify(input.data ?? {});
      if (data.length > 16384) data = JSON.stringify({ truncated: true, bytes: data.length });
      const existing = byKey(key); const stamp = at.toISOString();
      if (existing) {
        deps.db.execute("UPDATE events SET occurrences = occurrences + 1, last_seen_at = ?, severity = ?, title = ?, body = ?, data = ? WHERE id = ?",
          [stamp, input.severity, title, body, data, existing.id]);
      } else {
        deps.db.execute("INSERT INTO events(type, severity, key, title, body, data, occurrences, delivery, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
          [input.type, input.severity, key, title, body, data, defaultRouting[input.type], stamp, stamp]);
      }
      const row = byKey(key); if (!row) throw new Error("Event row missing after write");
      const event = toEvent(row); const fresh = !existing;
      for (const handler of handlers) {
        try { handler(event, fresh); }
        catch (error) { deps.logger.error("event handler failed", { type: input.type, error: String(error) }); }
      }
      return event;
    },
    subscribe(handler) { handlers.add(handler); return () => { handlers.delete(handler); }; },
    list(query) {
      const q = EventQuerySchema.parse(query);
      const clauses: string[] = []; const values: (string | number)[] = [];
      if (q.type) { clauses.push("type = ?"); values.push(q.type); }
      if (q.severity) { clauses.push("severity = ?"); values.push(q.severity); }
      if (q.from) { clauses.push("last_seen_at >= ?"); values.push(new Date(q.from).toISOString()); }
      if (q.to) { clauses.push("last_seen_at <= ?"); values.push(new Date(q.to).toISOString()); }
      const rows = Row.array().parse(deps.db.query(`SELECT * FROM events${clauses.length ? ` WHERE ${clauses.join(" AND ")}` : ""} ORDER BY last_seen_at DESC, id DESC LIMIT 5000`, values));
      return EventPageSchema.parse(page(rows.map(toEvent), q));
    },
    get(id) { const row = Row.array().parse(deps.db.query("SELECT * FROM events WHERE id = ?", [id]))[0]; return row ? toEvent(row) : null; },
  };
  return bus;
}
