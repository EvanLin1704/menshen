import { Cidr, z } from "@npc/shared";
import type { RawDecision } from "../../crowdsec/decisions-csv";
import { durationMs } from "../../crowdsec/decisions-csv";

export const STREAM_BANS_PATH = "/data/nginx/stream-bans.conf";
export const STREAM_BANS_HEADER = "# Active CrowdSec stream bans (managed by npc)\n";
export const STREAM_BANS_LIMIT = 50_000;

export function renderStreamBans(rows: readonly RawDecision[]): { content: string; count: number; capped: boolean } {
  const sources = new Set<string>();
  for (const row of [...rows].sort((a, b) => b.id - a.id)) {
    if (row.simulated || row.type !== "ban" || !["ip", "range"].includes(row.scope.toLowerCase()) || durationMs(row.expiration) <= 0) continue;
    sources.add(Cidr.parse(row.value));
  }
  const capped = sources.size > STREAM_BANS_LIMIT;
  const values = [...sources].slice(0, STREAM_BANS_LIMIT).sort();
  return { content: STREAM_BANS_HEADER + values.map((value) => `deny ${value};\n`).join(""), count: values.length, capped };
}

export function validateStreamBans(content: string): number {
  z.string().max(4 * 1024 * 1024).parse(content);
  if (!content.startsWith(STREAM_BANS_HEADER) || !content.endsWith("\n")) throw new Error("Invalid stream bans file");
  const lines = content.slice(STREAM_BANS_HEADER.length).split("\n");
  lines.pop();
  if (lines.length > STREAM_BANS_LIMIT) throw new Error("Too many stream bans");
  for (const line of lines) {
    const match = /^deny (\S+);$/.exec(line);
    if (!match) throw new Error("Invalid stream ban directive");
    Cidr.parse(match[1]);
  }
  return lines.length;
}
