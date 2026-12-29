import { createHash, randomUUID } from "node:crypto";
import { basename, dirname, isAbsolute, join } from "node:path";
import { z } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import { atomicText, link } from "./files";

const relativePath = z.string().min(1).refine((value) => !isAbsolute(value) && !/[\\\0]/.test(value) &&
  value.split("/").every((part) => part !== "" && part !== "." && part !== ".."), "Invalid seed path");
const absolutePath = z.string().refine((value) => isAbsolute(value) && !/[\\\0]/.test(value) &&
  !value.split("/").some((part) => part === "." || part === ".."), "Invalid seed directory");
const installDirectories = ["collections", "parsers", "scenarios", "postoverflows", "appsec-configs", "appsec-rules", "contexts"];
const hubTarget = "/data/crowdsec/hub/";
const inside = (root: string, path: string) => join(absolutePath.parse(root), relativePath.parse(path));
const hasCode = (error: unknown, code: string) => error instanceof Error && "code" in error && error.code === code;

function inventory(files: FileSystem, seedDir: string) {
  absolutePath.parse(seedDir);
  const hub: string[] = [], data: string[] = [], patterns: string[] = [], patternDirectories: string[] = [];
  const links: { path: string; target: string }[] = [];
  const walk = (path: string, kind: "hub" | "data" | "patterns" | "install") => {
    const source = inside(seedDir, path);
    const target = link(files, source);
    if (target !== undefined) {
      if (kind !== "install" || !target.startsWith(hubTarget) ||
        (path.startsWith("parsers/") && path.split("/").length < 3)) throw new Error("Invalid seed symlink");
      relativePath.parse(target.slice(hubTarget.length));
      links.push({ path, target });
      return;
    }
    let names: string[];
    try { names = files.list(source); }
    catch (error) {
      if (!hasCode(error, "ENOTDIR")) throw error;
      if (!files.exists(source, "file")) throw new Error("Missing seed file");
      if (kind === "hub") hub.push(path);
      else if (kind === "data") data.push(path);
      else if (kind === "patterns") patterns.push(path);
      return;
    }
    if (kind === "patterns") patternDirectories.push(path);
    for (const name of names.sort()) {
      relativePath.parse(name);
      if (name.includes("/")) throw new Error("Invalid seed directory entry");
      walk(`${path}/${name}`, kind);
    }
  };
  for (const [path, kind] of [["hub", "hub"], ["data", "data"], ["patterns", "patterns"],
    ...installDirectories.map((path) => [path, "install"] as const)] as const) {
    if (link(files, inside(seedDir, path)) !== undefined) throw new Error("Invalid seed directory symlink");
    if (files.exists(inside(seedDir, path))) walk(path, kind);
  }
  return { hub: hub.sort(), data: data.sort(), patterns: patterns.sort(), patternDirectories,
    links: links.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) };
}

function fingerprint(files: FileSystem, seedDir: string, seed: ReturnType<typeof inventory>): string {
  return createHash("sha256").update(files.readFile(inside(seedDir, "hub/.index.json")))
    .update("\0").update(JSON.stringify(seed.links.map(({ path }) => path)))
    .update("\0").update(JSON.stringify(seed.data)).digest("hex");
}

export function seedFingerprint(files: FileSystem, seedDir: string): string {
  return fingerprint(files, seedDir, inventory(files, seedDir));
}

function occupied(files: FileSystem, path: string): boolean {
  try { return files.list(dirname(path)).includes(basename(path)); }
  catch (error) { if (hasCode(error, "ENOENT")) return false; throw error; }
}

export function syncSeed(files: FileSystem, seedDir: string, root: string): { added: number; linked: number; dataFiles: number } {
  absolutePath.parse(root);
  const seed = inventory(files, seedDir);
  const version = fingerprint(files, seedDir, seed);
  const copy = (path: string): boolean => {
    const destination = inside(root, path);
    if (occupied(files, destination)) return false;
    files.mkdir(dirname(destination));
    const temporary = `${destination}.npc-${randomUUID()}`;
    try {
      files.writeFile(temporary, files.readFile(inside(seedDir, path)), true);
      files.chmod(temporary, 0o600);
      if (occupied(files, destination)) return false;
      files.rename(temporary, destination);
      return true;
    } finally { if (files.exists(temporary)) files.remove(temporary); }
  };
  files.mkdir(root);
  const added = seed.hub.filter(copy).length;
  const dataFiles = seed.data.filter(copy).length;
  let linked = 0;
  for (const { path, target } of seed.links) {
    const destination = inside(root, path);
    if (occupied(files, destination)) continue;
    files.mkdir(dirname(destination));
    files.symlink(target, destination); linked++;
  }
  if (!occupied(files, inside(root, "patterns")) && seed.patternDirectories.length) {
    for (const path of seed.patternDirectories) files.mkdir(inside(root, path));
    for (const path of seed.patterns) copy(path);
  }
  const marker = inside(root, ".seed-version");
  if (!files.exists(marker) || files.readText(marker).trim() !== version) atomicText(files, marker, `${version}\n`);
  return { added, linked, dataFiles };
}
