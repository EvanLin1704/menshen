import { join } from "node:path";
import { LOGS_DEFAULTS } from "@npc/shared";
import { createTestLayout } from "../testing/fixtures";
import { createLogger } from "../adapters/logger";
import { createAccessLogReader } from "./reader";

export const httpRaw = (id: number, extra: Record<string, string> = {}) => ({
  time: `2026-11-20T12:00:${String(id).padStart(2, "0")}+08:00`, clientIp: "203.0.113.27", country: "TW", hostId: "proxy:3", hostKind: "proxy",
  host: "example.test", method: "GET", uri: `/path/${id}`, protocol: "HTTP/2.0", status: "200", bytesSent: "120",
  requestTime: "0.125", upstreamStatus: "200", userAgent: "Example Browser", referer: "", tls: "TLSv1.3", stopped: "0", ...extra,
});
export const streamRaw = (id: number, extra: Record<string, string> = {}) => ({
  time: `2026-11-20T12:00:${String(id).padStart(2, "0")}+08:00`, clientIp: "2001:db8::5", country: "ZZ", streamId: "7", listenPort: "1234",
  protocol: "UDP", status: "200", bytesReceived: "16", bytesSent: "8", sessionTime: "0.5", upstream: "192.0.2.5:53", ...extra,
});
export function logFixture(options: Partial<Parameters<typeof createAccessLogReader>[0]> = {}) {
  const layout = createTestLayout(), lines: string[] = [], directory = join(layout.config.dataDir, "logs/access");
  layout.files.mkdir(directory);
  const logger = createLogger("access-test", (line) => { lines.push(line); });
  const reader = createAccessLogReader({ files: layout.files, dataDir: layout.config.dataDir, logger, settings: () => ({ ...LOGS_DEFAULTS }), ...options });
  const write = (name: string, rows: unknown[]) => layout.files.writeText(join(directory, name), rows.map((row) => typeof row === "string" ? row : JSON.stringify(row)).join("\n") + "\n");
  return { ...layout, directory, lines, logger, reader, write };
}
