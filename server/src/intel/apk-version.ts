/* eslint-disable security/detect-unsafe-regex -- The apk grammar runs only on at most 64 ASCII characters. */
import { VersionTextSchema, z } from "@npc/shared";

export const ApkVersionSchema = VersionTextSchema.pipe(z.string().regex(/^\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*(?:-r\d+)?$/));
const suffixOrder = new Map([ ["alpha", -4], ["beta", -3], ["pre", -2], ["rc", -1], ["cvs", 1], ["svn", 2], ["git", 3], ["hg", 4], ["p", 5] ]);
function parse(value: string) {
  if (!ApkVersionSchema.safeParse(value).success) return null;
  const [base = "", ...suffixes] = value.replace(/-r\d+$/, "").split("_");
  return { digits: (base.match(/^\d+(?:\.\d+)*/) ?? [""])[0].split("."), letter: base.match(/[a-z]$/)?.[0] ?? "",
    suffixes: suffixes.map((suffix) => ({ rank: suffixOrder.get(suffix.replace(/\d+$/, "")) ?? 0, number: suffix.match(/\d+$/)?.[0] ?? "0" })),
    revision: value.match(/-r(\d+)$/)?.[1] ?? "0" };
}
const numeric = (a: string, b: string) => BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0;
export function compareApkVersions(left: string, right: string): number | null {
  const a = parse(left), b = parse(right);
  if (!a || !b) return null;
  for (let i = 0; i < Math.max(a.digits.length, b.digits.length); i++) {
    const x = a.digits.at(i), y = b.digits.at(i);
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const delta = i > 0 && (x.startsWith("0") || y.startsWith("0")) ? x < y ? -1 : x > y ? 1 : 0 : numeric(x, y);
    if (delta) return delta;
  }
  if (a.letter !== b.letter) return a.letter < b.letter ? -1 : 1;
  for (let i = 0; i < Math.max(a.suffixes.length, b.suffixes.length); i++) {
    const x = a.suffixes.at(i), y = b.suffixes.at(i);
    const delta = Math.sign((x?.rank ?? 0) - (y?.rank ?? 0)) || numeric(x?.number ?? "0", y?.number ?? "0");
    if (delta) return delta;
  }
  return numeric(a.revision, b.revision);
}
export function apkPrerelease(value: string): boolean {
  return parse(value)?.suffixes.some((suffix) => suffix.rank < 0) ?? false;
}
