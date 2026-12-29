import { Cidr, z } from "@npc/shared";
import { csvId, readRawCsv } from "./alerts-csv";

export function durationMs(value: string): number {
  if (!value || value.length > 100) throw new Error("Invalid CrowdSec duration");
  const units = new Map([["h", 3600000], ["m", 60000], ["s", 1000], ["ms", 1], ["us", 0.001], ["µs", 0.001], ["ns", 0.000001]]);
  let result = 0;
  const source = value.startsWith("-") ? value.slice(1) : value;
  let consumed = 0;
  for (const match of source.matchAll(/([0-9.]+)(ms|us|µs|ns|h|m|s)/g)) {
    const numeric = (match[1] ?? "").split(".");
    if (match.index !== consumed || numeric.length > 2 || numeric.some((part) => !/^[0-9]+$/.test(part))) throw new Error("Invalid CrowdSec duration");
    consumed += match[0].length;
    result += Number(match[1]) * (units.get(match[2] ?? "") ?? 0);
  }
  if (consumed !== source.length || !consumed || !Number.isFinite(result)) throw new Error("Invalid CrowdSec duration");
  return value.startsWith("-") ? -result : result;
}

const header = ["id", "source", "ip", "reason", "action", "country", "as", "events_count", "expiration", "simulated", "alert_id"];
const cell = z.string().max(65536);
const scopeValue = cell.refine((input) => input.indexOf(":") > 0, "Missing decision scope").transform((input) => {
  const colon = input.indexOf(":");
  return { scope: input.slice(0, colon), value: input.slice(colon + 1) };
}).pipe(z.object({ scope: z.string().min(1).max(100), value: cell.min(1) }).superRefine((row, ctx) => {
  if (["ip", "range"].includes(row.scope.toLowerCase()) && !Cidr.safeParse(row.value).success) {
    ctx.addIssue({ code: "custom", message: "Invalid decision address" });
  }
}));
const expiration = z.string().max(100).refine((value) => {
  try { durationMs(value); return true; } catch { return false; }
}, "Invalid CrowdSec duration");
const rowSchema = z.tuple([csvId, z.string().min(1).max(100), scopeValue, cell, z.string().min(1).max(100), cell, cell,
  z.string().regex(/^[0-9]+(?![\s\S])/).transform(Number).pipe(z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER)),
  expiration, z.enum(["true", "false"]).transform((value) => value === "true"), csvId])
  .transform(([id, origin, source, reason, type, , , eventsCount, expiration, simulated, alertId]) =>
    ({ id, origin, ...source, reason, type, eventsCount, expiration, simulated, alertId }));

export type RawDecision = z.infer<typeof rowSchema>;
export function parseRawDecisions(csv: string): RawDecision[] {
  const rows: RawDecision[] = [];
  readRawCsv(csv, header, rowSchema, (row) => { rows.push(row); });
  return rows;
}
