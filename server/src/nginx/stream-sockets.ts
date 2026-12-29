import type { FileSystem } from "../adapters/fs";
import type { Logger } from "../adapters/logger";
import { STREAM_REJECT_SOCKET, STREAM_REJECT_UDP_SOCKET } from "./render/stream-geoip";

export function removeStaleStreamSockets(files: FileSystem, logger: Logger,
  paths: readonly string[] = [STREAM_REJECT_SOCKET, STREAM_REJECT_UDP_SOCKET]): void {
  for (const path of paths) {
    if (!files.exists(path)) continue;
    files.remove(path);
    logger.warn("Removed a stale nginx stream reject socket before starting nginx", { path });
  }
}
