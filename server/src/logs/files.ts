import { join } from "node:path";
import type { AccessLogKind } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";

export const ACCESS_DIRECTORY = "logs/access";
const rotatedPattern = /^(http|stream)-(\d{8}T\d{6}Z)\.log$/;
export function rotationStamp(date: Date): string { return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z"); }
export function logName(name: string): { kind: AccessLogKind; rotatedAt: number | null } | null {
  if (name === "http.log" || name === "stream.log") return { kind: name === "http.log" ? "http" : "stream", rotatedAt: null };
  const match = rotatedPattern.exec(name);
  if (!match) return null;
  const stamp = match[2]!;
  const time = Date.parse(`${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`);
  if (!Number.isFinite(time) || rotationStamp(new Date(time)) !== stamp) return null;
  return { kind: match[1] === "http" ? "http" : "stream", rotatedAt: time };
}
export function accessPath(files: FileSystem, dataDir: string, name: string): string {
  if (!logName(name)) throw new Error("Invalid access log filename");
  return files.resolve(join(dataDir, ACCESS_DIRECTORY, name));
}
export function listLogs(files: FileSystem, dataDir: string) {
  const directory = files.resolve(join(dataDir, ACCESS_DIRECTORY));
  if (!files.exists(directory, "directory")) return [];
  return files.list(directory).flatMap((name) => {
    const parsed = logName(name);
    if (!parsed) return [];
    const path = accessPath(files, dataDir, name);
    if (!files.exists(path, "file")) return [];
    return [{ ...parsed, name, path, size: files.fileSize(path) }];
  }).sort((a, b) => (b.rotatedAt ?? Infinity) - (a.rotatedAt ?? Infinity) || b.name.localeCompare(a.name));
}
