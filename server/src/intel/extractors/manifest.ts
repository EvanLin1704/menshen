import { HttpUrl, VersionTextSchema, z } from "@npc/shared";
import { compareVersions } from "../matching";
import { json } from "./common";
import type { Context, Extraction } from "./common";
export function extract(bytes: Uint8Array, context: Context): Extraction {
  const record = json(bytes, z.strictObject({ version: VersionTextSchema, url: HttpUrl.refine((value) => value.startsWith("https://")), notes: z.string().max(4000) }));
  if (compareVersions("npc", record.version, record.version) !== 0) throw new Error("Invalid manifest version");
  return { releases: [{ component: context.component, version: record.version, url: record.url, publishedAt: null }] };
}
