import { expect, test } from "bun:test";
import { basename, join } from "node:path";
import { createLogger } from "../adapters/logger";
import { createTestLayout, unsafeSymlinkForTest } from "../testing/fixtures";
import { STREAM_REJECT_SOCKET, STREAM_REJECT_UDP_SOCKET } from "./render/stream-geoip";
import { removeStaleStreamSockets } from "./stream-sockets";

test("stale TCP and UDP stream reject sockets are removed before start, and absent files do nothing", () => {
  const f = createTestLayout(), logs: string[] = [];
  const logger = createLogger("test", (line) => logs.push(line));
  const paths = [STREAM_REJECT_SOCKET, STREAM_REJECT_UDP_SOCKET].map((path) => join(f.config.runDir, basename(path)));
  try {
    removeStaleStreamSockets(f.files, logger, paths); expect(logs).toEqual([]);
    for (const path of paths) f.files.writeText(path, "");
    removeStaleStreamSockets(f.files, logger, paths);
    for (const path of paths) expect(f.files.exists(path)).toBe(false);
    expect(logs).toHaveLength(2); expect(logs.join("\n")).toContain("stale nginx stream reject socket");
    removeStaleStreamSockets(f.files, logger, paths); expect(logs).toHaveLength(2);
    const kept = join(f.config.runDir, "unrelated"); f.files.writeText(kept, "keep");
    unsafeSymlinkForTest(kept, paths[0]!);
    expect(() => removeStaleStreamSockets(f.files, logger, paths)).toThrow("symlink");
    expect(f.files.readText(kept)).toBe("keep");
  } finally { f.cleanup(); }
});
