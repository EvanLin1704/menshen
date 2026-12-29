import { z } from "@npc/shared";
import type { FileSystem } from "./adapters/fs";
import type { Logger } from "./adapters/logger";

const unusedEntries = new Set(["suricata", "lost+found"]);
const idSchema = z.string().regex(/^\d{1,10}$/).transform(Number).pipe(z.number().max(4_294_967_294));

export function parseOwner(args: readonly string[]): { uid: number; gid: number } {
  const parsed = z.tuple([idSchema, idSchema]).safeParse(args);
  if (!parsed.success) throw new Error("Usage: npc prepare-data <uid> <gid>");
  return { uid: parsed.data[0], gid: parsed.data[1] };
}

export function prepareDataDirectory(
  dataDir: string,
  target: { uid: number; gid: number },
  files: Pick<FileSystem, "owner" | "list" | "chownDirectory">,
  logger: Logger,
): "ready" | "in use" | "prepared" | "failed" {
  if (files.owner(dataDir).uid === target.uid) return "ready";
  try {
    if (files.list(dataDir).some((name) => !unusedEntries.has(name))) return "in use";
    files.chownDirectory(dataDir, target.uid, target.gid);
  } catch (error) {
    logger.warn("data directory ownership left unchanged", { directory: dataDir, ...target, error: String(error) });
    return "failed";
  }
  logger.info("data directory prepared", { directory: dataDir, ...target });
  return "prepared";
}
