import { join } from "node:path";
import type { FileSystem } from "../adapters/fs";
import { link } from "./files";

const ruleFileLimit = 1024 * 1024;
const setupEntry = /^-\s+([^\s]+)$/;
const segment = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/;
export const CRS_TUNING_START = "\nSecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=";

export function crsDirectory(files: FileSystem, root: string): string | null {
  const data = join(root, "data"), installed = join(root, "appsec-rules/crs.yaml");
  const target = link(files, installed);
  if (target !== undefined && !target.startsWith(join(root, "hub") + "/")) return null;
  const path = target ?? installed;
  if (!files.exists(path, "file")) return data;
  const entries = new Set(files.readFile(path, ruleFileLimit).toString("utf8").split("\n")
    .map((line) => setupEntry.exec(line.trim())?.[1]?.split("/") ?? []).filter((parts) => parts.at(-1) === "crs-setup.conf").map((parts) => parts.slice(0, -1).join("/")));
  const [directory] = entries;
  if (entries.size !== 1 || directory === undefined) return null;
  if (directory === "") return data;
  return directory.split("/").every((part) => segment.test(part)) ? join(data, directory) : null;
}

export function crsSetupBase(files: FileSystem, path: string, seed: string): string {
  const text = files.readText(files.exists(path, "file") ? path : seed);
  const tuning = text.indexOf(CRS_TUNING_START);
  return tuning < 0 ? text : text.slice(0, tuning);
}
