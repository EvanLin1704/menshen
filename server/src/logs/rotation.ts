import { join } from "node:path";
import { LogsSettingsSchema } from "@npc/shared";
import type { LogsSettings, AccessLogKind } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { Logger } from "../adapters/logger";
import type { NginxSupervisor } from "../supervisor/nginx";
import { ACCESS_DIRECTORY, accessPath, listLogs, rotationStamp } from "./files";

export interface RotationClock {
  now(): Date;
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(timer: unknown): void;
}
const realClock: RotationClock = {
  now: () => new Date(),
  setTimeout(callback, ms) { const timer = setTimeout(callback, ms); timer.unref(); return timer; },
  clearTimeout(timer) { clearTimeout(timer as ReturnType<typeof setTimeout>); },
};
const localDay = (date: Date) => `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
export function createAccessLogRotation(deps: {
  files: FileSystem; dataDir: string; nginx: Pick<NginxSupervisor, "reopen">; logger: Logger;
  settings: { read(): { logs: LogsSettings }; onChange(listener: (sections: string[]) => void): () => void };
  clock?: RotationClock; rotateBytes?: number;
}) {
  const { files, dataDir } = deps, clock = deps.clock ?? realClock;
  let minute: unknown, midnight: unknown, unsubscribe: (() => void) | undefined;
  let running = false, pending = false;
  const days = new Map<AccessLogKind, string>([["http", localDay(clock.now())], ["stream", localDay(clock.now())]]);
  const rotate = (kind: AccessLogKind): boolean => {
    const active = accessPath(files, dataDir, `${kind}.log`);
    if (!files.exists(active, "file") || files.fileSize(active) === 0) return true;
    const rotated = accessPath(files, dataDir, `${kind}-${rotationStamp(clock.now())}.log`);
    if (files.exists(rotated)) return false;
    files.rename(active, rotated);
    try { files.writeText(active, "", true); }
    catch (error) { files.rename(rotated, active); throw error; }
    pending = !deps.nginx.reopen() || pending;
    deps.logger.info("Access log rotated", { kind });
    return true;
  };
  const retain = (settings: LogsSettings) => {
    if (pending) return;
    const logs = listLogs(files, dataDir);
    let total = logs.reduce((sum, file) => sum + file.size, 0);
    const cutoff = clock.now().getTime() - settings.retentionDays * 86400000;
    for (const file of logs.filter((file) => file.rotatedAt !== null).reverse()) {
      if (file.rotatedAt! < cutoff || total > settings.maxTotalMiB * 1048576) {
        files.remove(file.path); total -= file.size;
      }
    }
  };
  const check = () => {
    if (pending) { pending = !deps.nginx.reopen(); if (pending) return; }
    const settings = LogsSettingsSchema.parse(deps.settings.read().logs);
    const today = localDay(clock.now());
    for (const kind of ["http", "stream"] as const) {
      const daily = days.get(kind) !== today;
      const active = accessPath(files, dataDir, `${kind}.log`);
      if (files.exists(active, "file") && (daily || files.fileSize(active) >= (deps.rotateBytes ?? 128 * 1048576) || files.fileSize(active) > settings.maxTotalMiB * 1048576)) {
        if (rotate(kind) && daily) days.set(kind, today);
      } else if (daily) days.set(kind, today);
    }
    if (!pending) {
      const logs = listLogs(files, dataDir);
      if (logs.filter((file) => file.rotatedAt === null).reduce((sum, file) => sum + file.size, 0) > settings.maxTotalMiB * 1048576) {
        for (const file of logs.filter((file) => file.rotatedAt === null && file.size > 0)) rotate(file.kind);
      }
    }
    retain(settings);
  };
  const safeCheck = () => { try { check(); } catch { deps.logger.error("Access log rotation failed"); } };
  const scheduleMinute = () => { minute = clock.setTimeout(() => { safeCheck(); if (running) scheduleMinute(); }, 60000); };
  const scheduleMidnight = () => {
    const now = clock.now(), next = new Date(now);
    next.setHours(24, 0, 0, 0);
    midnight = clock.setTimeout(() => { safeCheck(); if (running) scheduleMidnight(); }, next.getTime() - now.getTime());
  };
  return {
    check,
    start() {
      if (running) return;
      const directory = join(dataDir, ACCESS_DIRECTORY);
      files.mkdir(directory); files.chmodDirectory(directory, 0o750);
      running = true; safeCheck(); scheduleMinute(); scheduleMidnight();
      unsubscribe = deps.settings.onChange((sections) => { if (sections.includes("logs")) safeCheck(); });
    },
    stop() { running = false; clock.clearTimeout(minute); clock.clearTimeout(midnight); unsubscribe?.(); unsubscribe = undefined; },
  };
}
