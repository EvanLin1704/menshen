import { RuleName, VersionTextSchema, z } from "@npc/shared";
import { json } from "./common";
import type { Context, Extraction } from "./common";
const Categories = ["appsec-configs", "appsec-rules", "collections", "contexts", "parsers", "postoverflows", "scenarios"];
export function extract(bytes: Uint8Array, context: Context & { previous?: Record<string, string> }): Extraction & { items: Record<string, string>; added: string[]; changed: string[]; vpatches: string[] } {
  const raw = json(bytes, z.record(z.string(), z.record(RuleName, z.object({ version: VersionTextSchema }))));
  if (!Object.keys(raw).length || Object.keys(raw).some((key) => !Categories.includes(key))) throw new Error("Unknown hub index format");
  const items = Object.fromEntries(Object.entries(raw).flatMap(([type, rows]) => Object.entries(rows).map(([name, item]) => [`${type}/${name}`, item.version])));
  if (!Object.keys(items).length) throw new Error("Empty hub index");
  const previous = new Map(Object.entries(context.previous ?? {}));
  const added = context.previous ? Object.keys(items).filter((name) => !previous.has(name)) : [];
  const changed = context.previous ? Object.entries(items).filter(([name, version]) => previous.get(name) !== version).map(([name]) => name) : [];
  return { items, added, changed, vpatches: added.filter((name) => /\/vpatch-CVE-\d{4}-\d{4,7}(?:$|-)/i.test(name)), releases: [] };
}
