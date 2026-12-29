import { z } from "zod";

export const MetricsHostIdSchema = z.string().max(40).regex(/^(0|(?:proxy|redirection|dead):[1-9][0-9]{0,15})$/);
export const MetricsRangeSchema = z.enum(["1h", "24h", "7d", "30d"]);
export const MetricsQuerySchema = z.strictObject({
  range: MetricsRangeSchema.default("24h"),
  hostId: z.union([MetricsHostIdSchema, z.literal("")]).optional(),
});
export const METRICS_BUCKET_MS = [50, 100, 250, 500, 1000, 2500, 5000] as const;
const count = z.number().finite().nonnegative();
export const MetricsPointSchema = z.strictObject({
  bucket: z.iso.datetime(), requests: count, s4xx: count, s5xx: count, stopped: count, bytes: count,
  p95Ms: count.nullable(), p95Overflow: z.boolean(), samples: z.number().int().nonnegative(),
});
export const MetricsHostSchema = z.strictObject({ hostId: MetricsHostIdSchema, displayName: z.string() });
export const MetricsSummarySchema = MetricsHostSchema.extend({
  requests: count, s5xx: count, s5xxRatio: z.number().min(0).max(1), stopped: count, bytes: count,
  p95Ms: count.nullable(), p95Overflow: z.boolean(), sparkline: z.array(MetricsPointSchema).max(720),
});
export const MetricsResponseSchema = z.strictObject({
  range: MetricsRangeSchema, hostId: MetricsHostIdSchema.nullable(), from: z.iso.datetime(), to: z.iso.datetime(),
  stepSeconds: z.union([z.literal(60), z.literal(300), z.literal(3600)]), approximateP95: z.literal(true),
  points: z.array(MetricsPointSchema).max(720), hosts: z.array(MetricsHostSchema), summaries: z.array(MetricsSummarySchema),
});
export type MetricsRange = z.infer<typeof MetricsRangeSchema>;
export type MetricsQuery = z.infer<typeof MetricsQuerySchema>;
export type MetricsPoint = z.infer<typeof MetricsPointSchema>;
export type MetricsResponse = z.infer<typeof MetricsResponseSchema>;
