import { z } from "@npc/shared";
import type { Source } from "../sources";
import { date, json, ver } from "./common";
import type { Context, Extraction } from "./common";
const Tag = z.object({ name: z.string().min(1).max(200), commit: z.object({ sha: z.string().regex(/^[0-9a-f]{40}$/) }) });
const Ref = z.object({ ref: z.string().min(1).max(200), object: z.object({ type: z.enum(["tag", "commit"]), sha: z.string().regex(/^[0-9a-f]{40}$/) }) });
const Release = z.object({ tag_name: z.string().min(1).max(200), draft: z.boolean(), prerelease: z.boolean(),
  published_at: z.string().nullable(), html_url: z.string().url() });
export function extract(bytes: Uint8Array, context: Context & { source: Source }): Extraction {
  const { source } = context;
  if (!source.repo || !source.tag) throw new Error("Missing GitHub mapping");
  const rows = source.refs ? json(bytes, Ref.array().max(2000)).map((item) => ({ tag: item.ref.replace(/^refs\/tags\//, ""), publishedAt: null, prerelease: false })) :
    source.kind === "github_tags" ? json(bytes, Tag.array().max(100)).map((item) => ({ tag: item.name, publishedAt: null, prerelease: false })) :
    json(bytes, Release.array().max(100)).filter((item) => !item.draft).map((item) => ({ tag: item.tag_name, publishedAt: date(item.published_at), prerelease: item.prerelease }));
  const releases = rows.flatMap((item) => {
    const matched = source.tag?.exec(item.tag)?.[1];
    if (!matched) return [];
    return [{ component: context.component, version: ver(matched), publishedAt: item.publishedAt, prerelease: item.prerelease,
      url: `https://github.com/${source.repo}/${source.kind === "github_tags" ? "tree" : "releases/tag"}/${encodeURIComponent(item.tag)}` }];
  });
  if (rows.length && !releases.length) throw new Error("Unrecognized GitHub version tags");
  return { releases };
}
