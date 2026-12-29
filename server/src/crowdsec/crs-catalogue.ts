import { join } from "node:path";
import { RuleId, WafCategoryKeySchema, z } from "@npc/shared";
import type { WafCategoryKey } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";

export const CRS_FILE_LIMIT = 2 * 1024 * 1024;
const statementLimit = 256 * 1024;
const fileCategories = new Map<string, WafCategoryKey>([
  ["911", "method"], ["913", "scanner"], ["920", "protocol"], ["921", "protocol-attack"], ["922", "multipart"],
  ["930", "lfi"], ["931", "rfi"], ["932", "rce"], ["933", "php"], ["934", "generic"],
  ["941", "xss"], ["942", "sqli"], ["943", "fixation"], ["944", "java"],
]);
export const CrsRuleSchema = z.strictObject({ id: RuleId, category: WafCategoryKeySchema, paranoia: z.number().int().min(1).max(4) });
export const CRS_LEVEL_2_RULES: ReadonlySet<string> = new Set(["920420", "941310"]);
export type CrsRule = z.infer<typeof CrsRuleSchema>;
export type CrsCatalogue = { crsVersion: string | null; rules: CrsRule[] };

function argumentsOf(statement: string): string[] {
  const args: string[] = [];
  let token = "", quoted = false, escaped = false, active = false;
  for (const char of statement) {
    if (escaped) { token += char; escaped = false; continue; }
    if (char === "\\") { token += char; escaped = true; active = true; continue; }
    if (char === '"') { quoted = !quoted; active = true; continue; }
    if (!quoted && /\s/.test(char)) {
      if (active) { args.push(token); token = ""; active = false; }
    } else { token += char; active = true; }
  }
  if (quoted || escaped) return [];
  if (active) args.push(token);
  return args;
}
function actionsOf(value: string): string[] {
  const actions: string[] = [];
  let token = "", quoted = false, escaped = false;
  for (const char of value) {
    if (escaped) { token += char; escaped = false; continue; }
    if (char === "\\") { token += char; escaped = true; continue; }
    if (char === "'") quoted = !quoted;
    if (char === "," && !quoted) { actions.push(token.trim()); token = ""; }
    else token += char;
  }
  if (quoted || escaped) return [];
  actions.push(token.trim()); return actions;
}
const idsOf = (actions: string[]) => actions.flatMap((action) => /^id:[1-9][0-9]{0,6}$/.test(action) ? [action.slice(3)] : []);
function* ruleActions(text: string): Generator<string[]> {
  if (Buffer.byteLength(text) > CRS_FILE_LIMIT) throw new Error("CRS file exceeds read limit");
  let statement = "", oversized = false;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const continued = line.endsWith("\\");
    if (!oversized) statement += `${continued ? line.slice(0, -1) : line} `;
    if (statement.length > statementLimit) { oversized = true; statement = ""; }
    if (continued) continue;
    const args = oversized ? [] : argumentsOf(statement.trim());
    statement = ""; oversized = false;
    const value = args[0] === "SecRule" && args.length === 4 ? args[3] : args[0] === "SecAction" && args.length === 2 ? args[1] : undefined;
    if (value !== undefined) yield actionsOf(value);
  }
}
export function crsRuleMessage(text: string, id: string): string | null {
  for (const actions of ruleActions(text)) if (idsOf(actions).includes(id)) {
    const message = actions.find((action) => action.startsWith("msg:'") && action.endsWith("'"));
    return message ? message.slice(5, -1).replace(/\p{C}/gu, "").slice(0, 300) : null;
  }
  return null;
}
export function parseCrsFile(text: string, category: WafCategoryKey): CrsCatalogue {
  WafCategoryKeySchema.parse(category);
  const rules = new Map<string, CrsRule>();
  const versions = new Set<string>();
  for (const actions of ruleActions(text)) {
    const ids = idsOf(actions);
    const levels = actions.flatMap((action) => {
      const match = /^tag:'paranoia-level\/([1-4])'$/.exec(action); return match ? [Number(match[1])] : [];
    });
    for (const action of actions) {
      const match = /^ver:'OWASP_CRS\/([A-Za-z0-9._-]{1,64})'$/.exec(action);
      if (match) versions.add(match[1]!);
    }
    if (ids.length === 1 && levels.length === 1) rules.set(ids[0]!, { id: ids[0]!, category, paranoia: levels[0]! });
  }
  return { crsVersion: versions.size === 1 ? [...versions][0]! : null, rules: [...rules.values()] };
}

export function createCrsCatalogue(files: Pick<FileSystem, "exists" | "list" | "readFile" | "fileVersion">, location: () => string) {
  const cache = new Map<string, { version: string; parsed: CrsCatalogue }>();
  let previous: string | undefined;
  return { message(id: string): string | null {
    const directory = location();
    const name = files.exists(directory, "directory") ? files.list(directory).find((name) => /^REQUEST-[0-9]{3}-[A-Z0-9_-]+\.conf$/.test(name) &&
      fileCategories.has(name.slice(8, 11)) && name.slice(8, 11) === RuleId.parse(id).slice(0, 3)) : undefined;
    return name === undefined ? null : crsRuleMessage(files.readFile(join(directory, name), CRS_FILE_LIMIT).toString("utf8"), id);
  }, read(): CrsCatalogue {
    const directory = location();
    if (directory !== previous) { cache.clear(); previous = directory; }
    if (!files.exists(directory, "directory")) { cache.clear(); return { crsVersion: null, rules: [] }; }
    const names = files.list(directory).filter((name) => /^REQUEST-[0-9]{3}-[A-Z0-9_-]+\.conf$/.test(name) && fileCategories.has(name.slice(8, 11))).sort();
    if (names.length > 64) throw new Error("Too many CRS category files");
    for (const name of cache.keys()) if (!names.includes(name)) cache.delete(name);
    const rules = new Map<string, CrsRule>(), versions = new Set<string>();
    for (const name of names) {
      const path = join(directory, name), version = files.fileVersion(path);
      let entry = cache.get(name);
      if (!entry || entry.version !== version) {
        entry = { version, parsed: parseCrsFile(files.readFile(path, CRS_FILE_LIMIT).toString("utf8"), fileCategories.get(name.slice(8, 11))!) };
        cache.set(name, entry);
      }
      if (entry.parsed.crsVersion) versions.add(entry.parsed.crsVersion);
      for (const rule of entry.parsed.rules) {
        if (rules.has(rule.id)) throw new Error("Duplicate CRS attack rule id");
        rules.set(rule.id, CRS_LEVEL_2_RULES.has(rule.id) ? { ...rule, paranoia: Math.max(rule.paranoia, 2) } : rule);
      }
      if (rules.size > 10000) throw new Error("Too many CRS attack rules");
    }
    return { crsVersion: versions.size === 1 ? [...versions][0]! : null, rules: [...rules.values()].sort((a, b) => Number(a.id) - Number(b.id)) };
  } };
}
