import { BlockList, isIP } from "node:net";
import { AccessLogPageSchema, AccessLogQuerySchema, HttpAccessEntrySchema, StreamAccessEntrySchema, z } from "@npc/shared";
import type { AccessLogKind, AccessLogPage, AccessLogQuery, HttpAccessEntry, StreamAccessEntry, LogsSettings } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { Logger } from "../adapters/logger";
import { ApiError } from "../hosts/http";
import { listLogs, logName } from "./files";

export const ACCESS_SCAN_BYTES = 64 * 1048576;
export const ACCESS_SCAN_MS = 1500;
export const ACCESS_CHUNK_BYTES = 65536;
export const ACCESS_LINE_BYTES = 16384;
type Entry = HttpAccessEntry | StreamAccessEntry;
type Handle = ReturnType<FileSystem["openReader"]>;
const rawText = z.string();
const common = { time: z.string().datetime({ offset: true }), clientIp: rawText, country: rawText, status: rawText, bytesSent: rawText };
const rawHttp = z.strictObject({ ...common, hostId: rawText, hostKind: rawText, host: rawText, method: rawText, uri: rawText,
  protocol: rawText, requestTime: rawText, upstreamStatus: rawText, userAgent: rawText, referer: rawText, tls: rawText, stopped: z.enum(["0", "1"]) });
const rawStream = z.strictObject({ ...common, streamId: rawText, listenPort: rawText, protocol: z.enum(["TCP", "UDP"]), bytesReceived: rawText, sessionTime: rawText, upstream: rawText });
const nullable = (value: string) => value === "" || value === "-" ? null : value;
function number(value: string): number {
  const parts = value.split(".");
  return value.length <= 32 && parts.length <= 2 && parts.every((part) => /^[0-9]+$/.test(part)) ? Number(value) : NaN;
}
export function parseAccessLine(kind: AccessLogKind, line: Buffer): Entry | null {
  if (!line.length || line.length > ACCESS_LINE_BYTES) return null;
  try {
    const value: unknown = JSON.parse(line.toString("utf8"));
    if (kind === "http") {
      const raw = rawHttp.parse(value), pair = /^(proxy|redirection|dead):([1-9][0-9]*)$/.exec(raw.hostId);
      if (pair && pair[1] !== raw.hostKind) return null;
      const { requestTime, ...fields } = raw;
      return HttpAccessEntrySchema.parse({ ...fields, time: new Date(raw.time).toISOString(), country: /^[A-Z]{2}$/.test(raw.country) && raw.country !== "ZZ" ? raw.country : null,
        hostId: pair ? number(pair[2]!) : null, hostKind: nullable(raw.hostKind),
        host: raw.host.slice(0, 255), method: raw.method.slice(0, 16), uri: raw.uri.slice(0, 2048), protocol: raw.protocol.slice(0, 16),
        status: number(raw.status), bytesSent: number(raw.bytesSent),
        requestTimeMs: number(requestTime) * 1000, upstreamStatus: nullable(raw.upstreamStatus.slice(0, 64)),
        userAgent: raw.userAgent.slice(0, 512), referer: raw.referer.slice(0, 512), tls: nullable(raw.tls.slice(0, 32)), stopped: raw.stopped === "1" });
    }
    const raw = rawStream.parse(value);
    const { sessionTime, ...fields } = raw;
    return StreamAccessEntrySchema.parse({ ...fields, time: new Date(raw.time).toISOString(), country: /^[A-Z]{2}$/.test(raw.country) && raw.country !== "ZZ" ? raw.country : null,
      streamId: nullable(raw.streamId) === null ? null : number(raw.streamId), listenPort: number(raw.listenPort),
      protocol: raw.protocol === "TCP" ? "tcp" : "udp", status: number(raw.status), bytesReceived: number(raw.bytesReceived), bytesSent: number(raw.bytesSent),
      sessionTimeMs: number(sessionTime) * 1000, upstream: nullable(raw.upstream.slice(0, 255)) });
  } catch { return null; }
}
const CursorSchema = z.strictObject({ v: z.literal(1), kind: z.enum(["http", "stream"]), file: z.string().max(40),
  identity: z.string().regex(/^[0-9]+:[0-9]+$/), offset: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER), discard: z.boolean() });
type Cursor = z.infer<typeof CursorSchema>;
function decodeCursor(value: string, kind: AccessLogKind): Cursor {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error();
    const bytes = Buffer.from(value, "base64url");
    if (bytes.toString("base64url") !== value) throw new Error();
    const cursor = CursorSchema.parse(JSON.parse(bytes.toString("utf8")) as unknown);
    if (cursor.kind !== kind || logName(cursor.file)?.kind !== kind) throw new Error();
    return cursor;
  } catch { throw new ApiError(400, "validation", "Invalid access log cursor"); }
}
const encodeCursor = (value: Cursor) => Buffer.from(JSON.stringify(value)).toString("base64url");
function predicate(query: AccessLogQuery): (entry: Entry) => boolean {
  let ips: BlockList | undefined;
  if (query.ip) {
    const [address, prefix] = query.ip.split("/");
    const type = isIP(address!) === 4 ? "ipv4" : "ipv6";
    ips = new BlockList(); ips.addSubnet(address!, prefix === undefined ? (type === "ipv4" ? 32 : 128) : Number(prefix), type);
  }
  const search = query.q?.toLowerCase(), from = query.from ? Date.parse(query.from) : -Infinity, to = query.to ? Date.parse(query.to) : Infinity;
  return (entry) => {
    if (Date.parse(entry.time) < from || Date.parse(entry.time) > to) return false;
    if (ips && !ips.check(entry.clientIp, isIP(entry.clientIp) === 4 ? "ipv4" : "ipv6")) return false;
    if (query.status !== undefined && (typeof query.status === "number" ? entry.status !== query.status : Math.floor(entry.status / 100) !== Number(query.status[0]))) return false;
    if ("hostId" in entry) {
      if (query.hostId !== undefined && query.hostId !== entry.hostId) return false;
      if (query.hostKind !== undefined && query.hostKind !== entry.hostKind) return false;
      if (query.stopped !== undefined && query.stopped !== entry.stopped) return false;
      if (search && ![entry.host, entry.uri, entry.userAgent].some((value) => value.toLowerCase().includes(search))) return false;
    } else {
      if (query.streamId !== undefined && query.streamId !== entry.streamId) return false;
      if (search && !entry.upstream?.toLowerCase().includes(search)) return false;
    }
    return true;
  };
}
export function createAccessLogReader(deps: { files: FileSystem; dataDir: string; settings: () => LogsSettings; logger: Logger;
  now?: () => number; maxBytes?: number; maxMs?: number }) {
  return { read(input: unknown, keep: (entry: Entry) => boolean = () => true): AccessLogPage {
    const query = AccessLogQuerySchema.parse(input), selected = predicate(query), now = deps.now ?? (() => performance.now());
    const matches = (entry: Entry) => selected(entry) && keep(entry);
    const deadline = now() + (deps.maxMs ?? ACCESS_SCAN_MS), maxBytes = deps.maxBytes ?? ACCESS_SCAN_BYTES;
    let scannedBytes = 0, malformed = 0, oversized = 0;
    const exhausted = () => scannedBytes >= maxBytes || now() >= deadline;
    const read = (file: Handle, offset: number, length: number) => {
      const bytes = file.read(offset, Math.min(length, Math.max(0, maxBytes - scannedBytes)));
      scannedBytes += bytes.length; return bytes;
    };
    const logs = listLogs(deps.files, deps.dataDir), files = logs.filter((file) => file.kind === query.kind);
    const totalBytes = logs.reduce((sum, file) => sum + file.size, 0);
    let oldestAt: string | null = null;
    const metadataBudget = Math.min(ACCESS_CHUNK_BYTES, Math.floor(maxBytes / 4));
    for (const file of [...files].reverse()) {
      if (exhausted() || scannedBytes >= metadataBudget) break;
      const handle = deps.files.openReader(file.path);
      try {
        let offset = 0, carry = Buffer.alloc(0), dropping = false;
        while (offset < Math.min(handle.size, file.size) && !exhausted() && scannedBytes < metadataBudget && oldestAt === null) {
          const chunk = read(handle, offset, Math.min(ACCESS_CHUNK_BYTES, file.size - offset, metadataBudget - scannedBytes));
          if (!chunk.length) break;
          offset += chunk.length;
          let start = 0;
          for (let i = 0; i < chunk.length; i++) if (chunk.at(i) === 10) {
            const part = chunk.subarray(start, i);
            if (!dropping && carry.length + part.length <= ACCESS_LINE_BYTES) {
              const entry = parseAccessLine(query.kind, Buffer.concat([carry, part]));
              if (entry) { oldestAt = entry.time; break; }
            }
            carry = Buffer.alloc(0); dropping = false; start = i + 1;
          }
          if (oldestAt === null) {
            const part = chunk.subarray(start);
            if (carry.length + part.length > ACCESS_LINE_BYTES) { dropping = true; carry = Buffer.alloc(0); }
            else if (!dropping) carry = Buffer.concat([carry, part]);
          }
        }
      } finally { handle.close(); }
      if (oldestAt !== null) break;
    }
    let cursor = query.cursor ? decodeCursor(query.cursor, query.kind) : null;
    if (cursor) {
      let found = -1;
      for (let i = 0; i < files.length; i++) {
        const handle = deps.files.openReader(files.at(i)!.path);
        try { if (handle.identity === cursor.identity) { found = i; break; } } finally { handle.close(); }
      }
      if (found < 0) throw new ApiError(400, "validation", "Access log cursor expired; restart the query");
      files.splice(0, found); cursor = { ...cursor, file: files[0]!.name };
    }
    const items: Entry[] = [];
    let nextCursor: string | null = null, truncated = false;
    scan: for (let index = 0; index < files.length; index++) {
      const file = files.at(index)!;
      const olderRotation = files.at(index + 1)?.rotatedAt;
      if (olderRotation !== null && olderRotation !== undefined && query.to && olderRotation > Date.parse(query.to) && !cursor) continue;
      const handle = deps.files.openReader(file.path);
      try {
        let position = cursor?.offset ?? Math.min(file.size, handle.size), lineEnd = position;
        let discard = cursor?.discard ?? false, carry = Buffer.alloc(0);
        if (position > handle.size) throw new ApiError(400, "validation", "Invalid access log cursor offset");
        const resume = (offset: number, dropping: boolean) => encodeCursor({ v: 1, kind: query.kind, file: file.name, identity: handle.identity, offset, discard: dropping });
        let initial = cursor === null;
        cursor = null;
        while (position > 0) {
          if (exhausted()) { nextCursor = resume(discard ? position : lineEnd, discard); truncated = true; break scan; }
          const length = Math.min(ACCESS_CHUNK_BYTES, position, maxBytes - scannedBytes), start = position - length;
          const chunk = read(handle, start, length);
          if (chunk.length !== length) throw new ApiError(400, "validation", "Access log changed; restart the query");
          if (initial && file.rotatedAt === null && chunk.at(-1) !== 10) discard = true;
          initial = false;
          let end = chunk.length;
          while (end > 0) {
            if (now() >= deadline) { nextCursor = resume(discard ? start + end : lineEnd, discard); truncated = true; break scan; }
            const newline = chunk.lastIndexOf(10, end - 1), low = newline + 1;
            const part = chunk.subarray(low, end);
            if (!discard) {
              if (part.length + carry.length > ACCESS_LINE_BYTES) { discard = true; carry = Buffer.alloc(0); oversized++; }
              else carry = Buffer.concat([part, carry]);
            }
            if (newline < 0 && start !== 0) break;
            const offset = newline < 0 ? 0 : start + newline;
            if (!discard && carry.length) {
              const entry = parseAccessLine(query.kind, carry);
              if (!entry) malformed++;
              else if (matches(entry)) items.push(entry);
            }
            carry = Buffer.alloc(0); discard = false; lineEnd = offset; end = newline;
            if (items.length >= query.limit) {
              if (offset > 0) nextCursor = resume(offset, false);
              else if (files.at(index + 1)) {
                const next = files.at(index + 1)!, nextHandle = deps.files.openReader(next.path);
                try { nextCursor = encodeCursor({ v: 1, kind: query.kind, file: next.name, identity: nextHandle.identity, offset: Math.min(next.size, nextHandle.size), discard: false }); }
                finally { nextHandle.close(); }
              }
              truncated = nextCursor !== null; break scan;
            }
          }
          position = start;
        }
      } finally { handle.close(); }
    }
    if (malformed || oversized) deps.logger.warn("Access log lines skipped", { malformed, oversized });
    const settings = deps.settings();
    return AccessLogPageSchema.parse({ kind: query.kind, items, nextCursor, truncated, scannedBytes, oldestAt,
      enabled: settings.enabled, retentionDays: settings.retentionDays, totalBytes });
  } };
}
