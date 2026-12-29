import { createHash } from "node:crypto";
import { Cidr, z } from "@npc/shared";
import { text } from "./common";
import type { Context, Extraction } from "./common";
export function extract(bytes: Uint8Array, context: Context & { previous?: string }): Extraction & { body: string } {
  const rows = z.array(Cidr).min(1).max(1000).parse(text(bytes).trim().split(/\r?\n/).map((line) => line.trim()));
  if (rows.some((row) => !row.includes("/") || row.includes(":") !== context.url.endsWith("ips-v6"))) throw new Error("Cloudflare address family mismatch");
  const body = [...new Set(rows)].sort().join("\n");
  const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
  return { body, releases: body === context.previous ? [] : [{ component: "cloudflare", version: `${context.now.toISOString()}-${hash}`,
    publishedAt: null, url: context.url }] };
}
