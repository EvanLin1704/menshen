/* eslint-disable security/detect-non-literal-fs-filename -- Sole filesystem boundary: paths are resolved, confined to paths.ts policy and checked for symlinks. Disk files use O_NOFOLLOW; the exact compiled Bun asset imports use its virtual reader. */
import {
  accessSync, closeSync, constants, fchmodSync, fchownSync, fstatSync, lstatSync, mkdirSync,
  mkdtempSync, openSync, readFileSync, readSync, readdirSync, realpathSync, renameSync,
  rmSync, writeFileSync, symlinkSync, readlinkSync, unlinkSync,
} from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, isAbsolute, join, parse, resolve, sep } from "node:path";
import { assetPaths, managedRoots, readConfig } from "../paths";
import type { ManagedRoots } from "../paths";

export interface FileSystem {
  resolve(path: string, access?: "read" | "write"): string;
  readFile(path: string, maxBytes?: number): Buffer;
  fileVersion(path: string): string;
  fileSize(path: string): number;
  openReader(path: string): { size: number; identity: string; read(offset: number, length: number): Buffer; close(): void };
  readText(path: string): string;
  writeText(path: string, value: string, exclusive?: boolean): void;
  writeFile(path: string, value: Uint8Array, exclusive?: boolean): void;
  exists(path: string, kind?: "file" | "directory"): boolean;
  mode(path: string): number;
  owner(path: string): { uid: number; gid: number };
  mkdir(path: string): void;
  assertWritableDirectory(path: string): void;
  temporaryDirectory(prefix: string): string;
  chmod(path: string, mode: number): void;
  chmodDirectory(path: string, mode: number): void;
  chownDirectory(path: string, uid: number, gid: number): void;
  rename(source: string, destination: string): void;
  list(path: string): string[];
  remove(path: string, recursive?: boolean): void;
  symlink(target: string, path: string): void;
  readlink(path: string): string;
  removeSymlink(path: string): void;
  replaceSymlink(target: string, path: string): void;
}

function missing(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}

function absolute(path: string): string {
  if (path.includes("\0") || path.includes("\\") || path.split("/").includes("..")) {
    throw new Error(`Filesystem traversal or invalid path rejected: ${path}`);
  }
  if (!isAbsolute(path)) throw new Error(`Filesystem path must be absolute: ${path}`);
  return resolve(path);
}

function contains(root: string, path: string): boolean {
  return path === root || path.startsWith(root + sep);
}

function checkComponents(path: string): void {
  let current = parse(path).root;
  for (const part of path.slice(current.length).split(sep).filter(Boolean)) {
    current = join(current, part);
    try {
      if (lstatSync(current).isSymbolicLink()) throw new Error(`Filesystem symlink rejected: ${current}`);
      if (realpathSync(current) !== current) throw new Error(`Filesystem canonical path mismatch: ${current}`);
    } catch (error) {
      if (missing(error)) return;
      throw error;
    }
  }
}

export function createFileSystem(roots: ManagedRoots): FileSystem {
  const writable = roots.writable.map(absolute);
  if (writable.includes(parse(process.cwd()).root)) throw new Error("Filesystem root cannot be a managed write directory");
  const readOnlyFiles = roots.readOnlyFiles.map(absolute);
  const readOnlyDirectories = (roots.readOnlyDirectories ?? []).map(absolute);
  if (readOnlyDirectories.includes(parse(process.cwd()).root)) throw new Error("Filesystem root cannot be a managed read directory");
  const checked = (path: string, access: "read" | "write" = "read") => {
    const target = absolute(path);
    if (access === "write" && readOnlyDirectories.some((root) => contains(root, target))) {
      throw new Error(`Filesystem read-only directory: ${target}`);
    }
    if (!writable.some((root) => contains(root, target)) && !(access === "read" &&
      (readOnlyFiles.includes(target) || readOnlyDirectories.some((root) => contains(root, target))))) {
      throw new Error(`Filesystem path outside managed roots: ${target}`);
    }
    checkComponents(target);
    return target;
  };
  const withFile = <T>(path: string, flags: number, operation: (fd: number) => T, access: "read" | "write" = "read"): T => {
    const target = checked(path, access);
    try {
      if (!lstatSync(target).isFile()) throw new Error(`Expected a regular file: ${path}`);
    } catch (error) { if (!missing(error)) throw error; }
    const fd = openSync(target, flags | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
    try {
      if (!fstatSync(fd).isFile()) throw new Error(`Expected a regular file: ${path}`);
      return operation(fd);
    } finally { closeSync(fd); }
  };
  const withDirectory = (path: string, operation: (fd: number) => void): void => {
    const target = checked(path, "write");
    if (!lstatSync(target).isDirectory()) throw new Error(`Expected a directory: ${path}`);
    const fd = openSync(target, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      if (!fstatSync(fd).isDirectory()) throw new Error(`Expected a directory: ${path}`);
      operation(fd);
    } finally { closeSync(fd); }
  };
  const protectRoot = (path: string) => {
    if (writable.includes(path)) throw new Error(`Cannot remove or rename a managed root: ${path}`);
    if (readOnlyDirectories.some((root) => contains(path, root))) throw new Error(`Cannot remove or rename a read-only root ancestor: ${path}`);
  };
  const checkTree = (path: string): void => {
    checked(path, "write");
    try {
      if (lstatSync(path).isDirectory()) for (const name of readdirSync(path)) checkTree(join(path, name));
    } catch (error) { if (!missing(error)) throw error; }
  };
  const read = (path: string, maxBytes?: number): Buffer => {
    const target = checked(path);
    if (target.startsWith("/$bunfs/") && Object.values(assetPaths).includes(target)) return readFileSync(target);
    return withFile(target, constants.O_RDONLY, (fd) => {
      if (maxBytes === undefined) return readFileSync(fd);
      if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || maxBytes > 64 * 1024 * 1024) throw new Error("Invalid file read limit");
      if (fstatSync(fd).size > maxBytes) throw new Error("File exceeds read limit");
      const content = Buffer.alloc(maxBytes + 1);
      let length = 0;
      while (length < content.length) {
        const bytes = readSync(fd, content, length, content.length - length, null);
        if (!bytes) break;
        length += bytes;
      }
      if (length > maxBytes) throw new Error("File exceeds read limit");
      return content.subarray(0, length);
    });
  };
  const linkPath = (path: string) => {
    const leaf = absolute(path);
    checked(dirname(leaf), "write");
    protectRoot(leaf);
    return leaf;
  };
  const linkTarget = (target: string, path: string) => {
    if (!target || target.includes("\0") || target.includes("\\") || target.split("/").includes("..")) {
      throw new Error("Invalid symlink target");
    }
    const destination = checked(isAbsolute(target) ? target : join(dirname(path), target), "write");
    if (destination === path) throw new Error("Self-referencing symlink rejected");
    return target;
  };
  return {
    symlink(target, path) {
      const leaf = linkPath(path);
      symlinkSync(linkTarget(target, leaf), leaf);
    },
    readlink(path) {
      const leaf = absolute(path);
      checked(dirname(leaf), "read");
      const target = readlinkSync(leaf);
      linkTarget(target, leaf);
      return target;
    },
    removeSymlink(path) {
      const leaf = linkPath(path);
      if (!lstatSync(leaf).isSymbolicLink()) throw new Error("Expected a symlink");
      linkTarget(readlinkSync(leaf), leaf);
      unlinkSync(leaf);
    },
    replaceSymlink(target, path) {
      const leaf = linkPath(path);
      const destination = linkTarget(target, leaf);
      try {
        if (!lstatSync(leaf).isSymbolicLink()) throw new Error("Refusing to replace a non-symlink");
      } catch (error) { if (!missing(error)) throw error; }
      const temporary = checked(join(dirname(leaf), `.link-${randomUUID()}`), "write");
      symlinkSync(destination, temporary);
      try { renameSync(temporary, leaf); } finally {
        try { unlinkSync(temporary); } catch (error) { if (!missing(error)) throw error; }
      }
    },
    resolve: checked,
    readFile: read,
    fileVersion(path) { return withFile(path, constants.O_RDONLY, (fd) => {
      const stat = fstatSync(fd); return `${stat.mtimeMs}:${stat.ctimeMs}:${stat.size}:${stat.ino}`;
    }); },
    openReader(path) {
      const target = checked(path);
      const fd = openSync(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const stat = fstatSync(fd);
        if (!stat.isFile()) throw new Error(`Expected a regular file: ${path}`);
        let closed = false;
        return {
          size: stat.size, identity: `${stat.dev}:${stat.ino}`,
          read(offset, length) {
            if (closed || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0 || length > 65536) throw new Error("Invalid bounded file read");
            const buffer = Buffer.alloc(Math.min(length, Math.max(0, stat.size - offset)));
            const count = readSync(fd, buffer, 0, buffer.length, offset);
            return buffer.subarray(0, count);
          },
          close() { if (!closed) { closed = true; closeSync(fd); } },
        };
      } catch (error) { closeSync(fd); throw error; }
    },
    fileSize(path) { return withFile(path, constants.O_RDONLY, (fd) => fstatSync(fd).size); },
    readText(path) { return read(path).toString("utf8"); },
    writeText(path, value, exclusive = false) {
      withFile(path, constants.O_WRONLY | constants.O_CREAT | (exclusive ? constants.O_EXCL : constants.O_TRUNC),
        (fd) => writeFileSync(fd, value), "write");
    },
    writeFile(path, value, exclusive = false) {
      withFile(path, constants.O_WRONLY | constants.O_CREAT | (exclusive ? constants.O_EXCL : constants.O_TRUNC),
        (fd) => writeFileSync(fd, value), "write");
    },
    exists(path, kind) {
      const target = checked(path);
      try {
        const stat = lstatSync(target);
        if ((kind === "file" && !stat.isFile()) || (kind === "directory" && !stat.isDirectory())) {
          throw new Error(`Expected a ${kind}: ${target}`);
        }
        return true;
      } catch (error) { if (missing(error)) return false; throw error; }
    },
    mode(path) { return lstatSync(checked(path)).mode & 0o777; },
    owner(path) {
      const { uid, gid } = lstatSync(checked(path));
      return { uid, gid };
    },
    mkdir(path) {
      const target = checked(path, "write");
      const root = writable.find((root) => contains(root, target));
      if (!root) throw new Error("Missing managed write root");
      if (!lstatSync(dirname(root)).isDirectory()) throw new Error(`Missing managed root parent: ${root}`);
      try { mkdirSync(root, { mode: 0o700 }); } catch (error) {
        if (!(error instanceof Error && "code" in error && error.code === "EEXIST")) throw error;
      }
      checked(target, "write");
      mkdirSync(target, { recursive: true, mode: 0o700 });
      checked(target, "write");
    },
    assertWritableDirectory(path) {
      const target = checked(path, "write");
      if (!lstatSync(target).isDirectory()) throw new Error(`Expected a directory: ${target}`);
      accessSync(target, constants.W_OK | constants.X_OK);
    },
    temporaryDirectory(prefix) {
      const target = checked(prefix, "write");
      if (writable.includes(target)) throw new Error("Temporary directory prefix must be inside a managed root");
      return checked(mkdtempSync(target), "write");
    },
    chmod(path, mode) { withFile(path, constants.O_RDONLY, (fd) => fchmodSync(fd, mode), "write"); },
    chmodDirectory(path, mode) { withDirectory(path, (fd) => fchmodSync(fd, mode)); },
    chownDirectory(path, uid, gid) { withDirectory(path, (fd) => fchownSync(fd, uid, gid)); },
    rename(source, destination) {
      const from = checked(source, "write");
      const to = checked(destination, "write");
      protectRoot(from); protectRoot(to);
      checkTree(from);
      renameSync(from, to);
    },
    list(path) { return readdirSync(checked(path)); },
    remove(path, recursive = false) {
      const target = checked(path, "write");
      protectRoot(target);
      checkTree(target);
      rmSync(target, { recursive, force: true });
    },
  };
}

export const defaultFileSystem = createFileSystem(managedRoots(readConfig({})));
