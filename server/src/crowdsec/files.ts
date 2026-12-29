import { dirname, join } from "node:path";
import type { FileSystem } from "../adapters/fs";

function code(error: unknown, expected: string): boolean {
  return error instanceof Error && "code" in error && error.code === expected;
}
export function atomicText(files: FileSystem, path: string, text: string): void {
  files.mkdir(dirname(path));
  const temporary = `${path}.npc-new`;
  files.writeText(temporary, text);
  files.chmod(temporary, 0o600);
  files.rename(temporary, path);
}
export function link(files: FileSystem, path: string): string | undefined {
  try { return files.readlink(path); }
  catch (error) { if (code(error, "EINVAL") || code(error, "ENOENT")) return undefined; throw error; }
}
export function copyTree(files: FileSystem, source: string, target: string, exclude: readonly string[] = []): void {
  const links: [string, string][] = [];
  const copy = (from: string, to: string) => {
    const destination = link(files, from);
    if (destination !== undefined) { links.push([destination, to]); return; }
    let names: string[];
    try { names = files.list(from); }
    catch (error) {
      if (!code(error, "ENOTDIR")) throw error;
      files.mkdir(dirname(to));
      const temporary = `${to}.npc-new`;
      files.writeFile(temporary, files.readFile(from));
      files.chmod(temporary, 0o600);
      files.rename(temporary, to); return;
    }
    files.mkdir(to);
    for (const name of names.sort()) copy(join(from, name), join(to, name));
  };
  files.mkdir(target);
  for (const name of files.list(source).filter((entry) => !exclude.includes(entry)).sort()) copy(join(source, name), join(target, name));
  for (const [destination, path] of links) files.replaceSymlink(destination, path);
}
export function removeTree(files: FileSystem, path: string): void {
  if (link(files, path) !== undefined) { files.removeSymlink(path); return; }
  if (!files.exists(path)) return;
  let names: string[];
  try { names = files.list(path); }
  catch (error) { if (!code(error, "ENOTDIR")) throw error; files.remove(path); return; }
  for (const name of names) removeTree(files, join(path, name));
  files.remove(path, true);
}
