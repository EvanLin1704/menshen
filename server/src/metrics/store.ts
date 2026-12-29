/* eslint-disable security/detect-object-injection -- SQL identifiers and count keys come only from fixed tuples; numeric indexes address arrays. */
import { METRICS_BUCKET_MS, MetricsHostIdSchema, z } from "@npc/shared";
import type { MetricsPoint, MetricsQuery, MetricsResponse } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { transaction } from "../auth";

export const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
export const fields = ["requests", "s1xx", "s2xx", "s3xx", "s4xx", "s5xx", "stopped", "bytes", "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7"] as const;
export type Counts = Record<typeof fields[number], number>;
export type MetricRow = Counts & { host_id: string; bucket: number; samples: number };
export const zero = (): Counts => ({ requests: 0, s1xx: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, stopped: 0, bytes: 0, b0: 0, b1: 0, b2: 0, b3: 0, b4: 0, b5: 0, b6: 0, b7: 0 });
const columns = [...fields, "samples"] as const;
const sums = columns.map(field => `SUM(${field}) AS ${field}`).join(", ");

export function p95(counts: Counts): { p95Ms: number | null; p95Overflow: boolean } {
  const buckets = [counts.b0, counts.b1, counts.b2, counts.b3, counts.b4, counts.b5, counts.b6, counts.b7];
  const total = buckets.reduce((sum, count) => sum + count, 0);
  if (!total) return { p95Ms: null, p95Overflow: false };
  let accumulated = 0;
  for (const [index, count] of buckets.entries()) {
    accumulated += count;
    if (accumulated >= Math.ceil(total * 0.95)) return { p95Ms: METRICS_BUCKET_MS[index] ?? 5000, p95Overflow: index === 7 };
  }
  return { p95Ms: null, p95Overflow: false };
}

export function createMetricsStore(db: DatabaseConnection) {
  const hosts = () => {
    const names = new Map<string, string>([["0", "Default / admin"]]);
    for (const [table, kind] of [["proxy_hosts", "proxy"], ["redirection_hosts", "redirection"], ["dead_hosts", "dead"]] as const) {
      for (const row of db.query<{ id: number; domain_names: string }>(`SELECT id, domain_names FROM ${table}`)) {
        names.set(`${kind}:${row.id}`, z.array(z.string()).parse(JSON.parse(row.domain_names) as unknown).join(", "));
      }
    }
    return names;
  };
  const retain = (now: number) => {
    const cutoff = Math.floor((now - 2 * DAY) / MINUTE) * MINUTE;
    db.execute(`INSERT INTO metrics_hour (host_id, bucket, ${columns.join(", ")})
      SELECT host_id, CAST(bucket / ${HOUR} AS INTEGER) * ${HOUR}, ${sums}
      FROM metrics_minute WHERE bucket < ? GROUP BY host_id, CAST(bucket / ${HOUR} AS INTEGER)
      ON CONFLICT(host_id, bucket) DO UPDATE SET ${columns.map(field => `${field} = metrics_hour.${field} + excluded.${field}`).join(", ")}`, [cutoff]);
    db.execute("DELETE FROM metrics_minute WHERE bucket < ?", [cutoff]);
    db.execute("DELETE FROM metrics_hour WHERE bucket < ?", [Math.floor((now - 30 * DAY) / HOUR) * HOUR]);
  };
  return {
    hosts,
    write(bucket: number, counters: Map<string, Counts>, now: number) {
      transaction(db, () => {
        for (const [hostId, counts] of counters) {
          db.execute(`INSERT INTO metrics_minute (host_id, bucket, ${columns.join(", ")})
            VALUES (?, ?, ${columns.map(() => "?").join(", ")}) ON CONFLICT(host_id, bucket) DO NOTHING`,
          [MetricsHostIdSchema.parse(hostId), bucket, ...fields.map(field => counts[field]), 1]);
        }
        retain(now);
      });
    },
    retain(now: number) { transaction(db, () => retain(now)); },
    read(query: MetricsQuery, now: number): MetricsResponse {
      const { range } = query;
      const hostId = query.hostId || null;
      const step = range === "1h" ? MINUTE : range === "24h" ? 5 * MINUTE : HOUR;
      const duration = range === "1h" ? HOUR : range === "24h" ? DAY : range === "7d" ? 7 * DAY : 30 * DAY;
      const completeMinute = Math.floor(now / MINUTE) * MINUTE;
      const to = Math.ceil(completeMinute / step) * step, from = to - duration;
      const rows = db.query<MetricRow>(`SELECT host_id, CAST(bucket / ? AS INTEGER) * ? AS bucket, ${sums}
        FROM (SELECT * FROM metrics_minute WHERE bucket >= ? AND bucket < ?
          UNION ALL SELECT * FROM metrics_hour WHERE bucket >= ? AND bucket < ?)
        GROUP BY host_id, CAST(bucket / ? AS INTEGER) ORDER BY bucket`, [step, step, from, completeMinute, from, completeMinute, step]);
      const names = hosts();
      for (const row of rows) if (!names.has(row.host_id)) names.set(row.host_id, `Deleted host (${row.host_id})`);
      const empty = (bucket: number, id = "0"): MetricRow => ({ ...zero(), bucket, host_id: id, samples: 0 });
      const timeline = () => Array.from({ length: duration / step }, (_, i) => empty(from + i * step));
      const totals = timeline(), perHost = new Map<string, MetricRow[]>();
      for (const id of names.keys()) if (!hostId || hostId === id) perHost.set(id, timeline());
      const add = (target: MetricRow, source: MetricRow) => { for (const field of columns) target[field] += source[field]; };
      for (const row of rows) {
        if (hostId && row.host_id !== hostId) continue;
        const index = (row.bucket - from) / step;
        const total = totals[index], host = perHost.get(row.host_id)?.[index];
        if (total && host) { add(total, row); add(host, row); }
      }
      const point = (row: MetricRow): MetricsPoint => ({ bucket: new Date(row.bucket).toISOString(), requests: row.requests,
        s4xx: row.s4xx, s5xx: row.s5xx, stopped: row.stopped, bytes: row.bytes, samples: row.samples, ...p95(row) });
      return { range, hostId, from: new Date(from).toISOString(), to: new Date(to).toISOString(),
        stepSeconds: step === MINUTE ? 60 : step === 5 * MINUTE ? 300 : 3600, approximateP95: true,
        points: totals.map(point), hosts: [...names].map(([hostId, displayName]) => ({ hostId, displayName })),
        summaries: [...perHost].map(([id, points]) => {
          const total = empty(from, id); for (const row of points) add(total, row);
          return { hostId: id, displayName: names.get(id)!, requests: total.requests, s5xx: total.s5xx,
            s5xxRatio: total.requests ? Math.min(1, total.s5xx / total.requests) : 0, stopped: total.stopped,
            bytes: total.bytes, ...p95(total), sparkline: points.map(point) };
        }).sort((a, b) => b.requests - a.requests || a.hostId.localeCompare(b.hostId)),
      };
    },
  };
}
export type MetricsStore = ReturnType<typeof createMetricsStore>;
