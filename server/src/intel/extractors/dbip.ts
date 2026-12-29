import { z } from "@npc/shared";
import { date, json } from "./common";
import type { Context, Extraction } from "./common";
export function extract(bytes: Uint8Array, context: Context): Extraction {
  const headers = json(bytes, z.object({ lastModified: z.string().min(1).max(64) }));
  const publishedAt = date(headers.lastModified);
  const edition = /dbip-country-lite-(\d{4}-\d{2})\.mmdb\.gz$/.exec(context.url)?.[1];
  if (!edition || !publishedAt) throw new Error("Invalid DB-IP edition metadata");
  return { releases: [{ component: "geoip", version: edition, publishedAt, url: context.url }] };
}
