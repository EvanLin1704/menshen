import { z } from "zod";
import { IdSchema, TimestampSchema } from "./api";
import { IpAddress } from "./grammars";
import { CountryCode } from "./security";

export const LiveCountryCode = z.union([CountryCode, z.literal("ZZ")]);
const count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const LiveCountrySchema = z.strictObject({ country: LiveCountryCode, requests: count, stopped: count });
export const LiveHostKind = z.enum(["proxy", "redirection", "dead"]);
export const LiveEventSchema = z.strictObject({
  id: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  at: TimestampSchema,
  sourceIp: IpAddress,
  country: LiveCountryCode,
  hostKind: LiveHostKind.nullable(), hostId: IdSchema.nullable(), hostName: z.string().min(1).max(253).nullable(),
  method: z.string().regex(/^[A-Z_-]{1,20}$/),
  path: z.string().max(512).regex(/^[^\p{Cc}]*$/u),
  status: z.number().int().min(100).max(999),
});
export const LIVE_EVENTS_MAX = 100;
export const LiveSnapshotSchema = z.strictObject({
  at: TimestampSchema,
  available: z.boolean(),
  geoip: z.boolean(),
  countries: z.array(LiveCountrySchema).max(300),
  events: z.array(LiveEventSchema).max(LIVE_EVENTS_MAX),
});
export const LiveTickSchema = z.strictObject({
  at: TimestampSchema,
  available: z.boolean(),
  countries: z.array(LiveCountrySchema).max(300),
  events: z.array(LiveEventSchema).max(LIVE_EVENTS_MAX),
  dropped: count,
});
export type LiveCountry = z.infer<typeof LiveCountrySchema>;
export type LiveEvent = z.infer<typeof LiveEventSchema>;
export type LiveSnapshot = z.infer<typeof LiveSnapshotSchema>;
export type LiveTick = z.infer<typeof LiveTickSchema>;
