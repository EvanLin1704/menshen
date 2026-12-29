import type { EventBus } from "../events/bus";
import { configDrift, emitSafely } from "../events/emitters";
import { createHash } from "node:crypto";
import { watch } from "node:fs";
import type { FSWatcher } from "node:fs";
import { join } from "node:path";
import { IdSchema, z } from "@npc/shared";
import type { EngineStatus } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";

export const relativeFile = z.union([z.literal("crowdsec/bouncer.conf"), z.string().max(1024).regex(/^(?:http|stream)\/(?:access\/)?[a-z0-9-]+\.(?:conf|htpasswd)(?![\s\S])/)] );
export const sha256 = (content: string | Buffer) => createHash("sha256").update(content).digest("hex");
export const CHECK_GENERATION = 999_999_999_999;
export function generationDirectory(root: string, generation: number): string { return join(root, `gen-${IdSchema.parse(generation)}`); }
export function readGeneration(files: FileSystem, directory: string): Map<string, string> {
  const result = new Map<string, string>();
  const visit = (path: string, relative: string) => {
    if (!files.exists(path)) return;
    for (const name of files.list(path).sort()) {
      const child = join(path, name);
      const key = relative ? `${relative}/${name}` : name;
      try { files.exists(child, "directory"); visit(child, key); }
      catch (error) {
        if (!files.exists(child, "file")) throw error;
        result.set(key, files.readText(child));
      }
    }
  };
  visit(directory, "");
  return result;
}
export interface Reconciler {
  check(): EngineStatus["drift"];
  start(): void;
  refresh(): void;
  close(): void;
}
export function createReconciler(deps: {
  files: FileSystem; db: DatabaseConnection; root: string; logger: Logger;
  events?: EventBus; current: () => number | null; busy?: () => boolean; intervalMs?: number;
}): Reconciler {
  const { files, db, root, logger } = deps;
  let drift: EngineStatus["drift"] = { detected: false, files: [] };
  let watchers: FSWatcher[] = [];
  let timer: ReturnType<typeof setInterval> | undefined;
  let pending: ReturnType<typeof setTimeout> | undefined;
  let watching = false;
  const check = () => {
    if (deps.busy?.()) return drift;
    const generation = deps.current();
    if (generation === null) return drift;
    const changed = new Set<string>();
    const directory = generationDirectory(root, generation);
    try {
      if (files.readlink(join(root, "current")) !== `gen-${generation}`) changed.add("current");
    } catch { changed.add("current"); }
    const expected = new Map(db.query<{ path: string; sha256: string }>("SELECT path, sha256 FROM config_generation_files WHERE generation_id = ? ORDER BY path", [generation]).map((row) => [relativeFile.parse(row.path), row.sha256]));
    for (const [path, digest] of expected) {
      try { if (sha256(files.readFile(join(directory, path))) !== digest) changed.add(path); }
      catch { changed.add(path); }
    }
    const scan = (path: string, relative: string) => {
      try {
        for (const name of files.list(path)) {
          const child = join(path, name);
          const key = relative ? `${relative}/${name}` : name;
          if (key === "http" || key === "stream" || key === "http/access" || key === "crowdsec") scan(child, key);
          else if (!expected.has(key)) changed.add(key.slice(0, 1024));
        }
      } catch { changed.add(relative || "current"); }
    };
    scan(directory, "");
    const next = { detected: changed.size > 0, files: [...changed].sort().slice(0, 10000) };
    if (next.detected && JSON.stringify(next) !== JSON.stringify(drift)) logger.warn("nginx configuration drift detected", { generationId: generation, files: next.files });
    if (next.detected && !drift.detected) emitSafely(deps.events, logger, () => configDrift(next.files));
    drift = next;
    return { detected: drift.detected, files: [...drift.files] };
  };
  const refresh = () => {
    for (const watcher of watchers) watcher.close();
    watchers = [];
    if (!watching) return;
    const generation = deps.current();
    if (generation === null) return;
    const onChange = () => {
      clearTimeout(pending);
      pending = setTimeout(() => { check(); }, 30);
      pending.unref();
    };
    try {
      const target = files.readlink(join(root, "current"));
      const resolved = files.resolve(join(root, target));
      if (resolved !== generationDirectory(root, generation)) { check(); return; }
      for (const path of [files.resolve(root), join(root, "current"), ...["http", "stream", "http/access", "crowdsec"].map((part) => files.resolve(join(resolved, part)))]) {
        if (path !== join(root, "current") && !files.exists(path)) continue;
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- Paths and the single intentional current symlink are confined and verified above; watch performs no file reads or writes.
        const watcher = watch(path, { persistent: false }, onChange);
        watcher.on("error", (error) => { logger.warn("nginx watch failed; periodic reconciliation remains active", { error: String(error) }); });
        watchers.push(watcher);
      }
    } catch (error) { logger.warn("nginx watch unavailable; periodic reconciliation remains active", { error: String(error) }); }
  };
  return {
    check, refresh,
    start() {
      if (watching) return;
      watching = true; refresh(); check();
      timer = setInterval(() => { check(); refresh(); }, deps.intervalMs ?? 600_000);
      timer.unref();
    },
    close() { watching = false; clearInterval(timer); clearTimeout(pending); for (const watcher of watchers) watcher.close(); watchers = []; },
  };
}
