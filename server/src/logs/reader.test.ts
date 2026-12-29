import { expect, test } from "bun:test";
import { join } from "node:path";
import { AccessLogPageSchema, LOGS_DEFAULTS } from "@npc/shared";
import { createAccessLogReader, parseAccessLine, ACCESS_CHUNK_BYTES } from "./reader";
import { httpRaw, streamRaw, logFixture } from "./testing";

const rows = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => httpRaw(from + i));
test("backward pages cross chunks and files without gaps or duplicates", () => {
  const f = logFixture();
  try {
    f.write("http-20261120T040010Z.log", rows(0, 10)); f.write("http-20261120T040020Z.log", rows(10, 20)); f.write("http.log", rows(20, 30));
    const seen: string[] = []; let cursor: string | undefined;
    do {
      const page = AccessLogPageSchema.parse(f.reader.read({ limit: 7, ...(cursor ? { cursor } : {}) }));
      expect(page.kind).toBe("http");
      if (page.kind === "http") seen.push(...page.items.map((row) => row.uri));
      expect(page.oldestAt).toBe("2026-11-20T04:00:00.000Z");
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    expect(seen).toEqual(Array.from({ length: 30 }, (_, i) => `/path/${29 - i}`));
    f.write("http.log", Array.from({ length: 230 }, (_, i) => httpRaw(i % 60, { uri: `/unique/${i}`, userAgent: "a".repeat(500) })));
    let first = f.reader.read({ limit: 101 }); const uris: string[] = [];
    for (;;) {
      if (first.kind === "http") uris.push(...first.items.map((entry) => entry.uri));
      if (!first.nextCursor) break;
      first = f.reader.read({ cursor: first.nextCursor, limit: 101 });
    }
    expect(uris.slice(0, 230)).toEqual(Array.from({ length: 230 }, (_, i) => `/unique/${229 - i}`));
  } finally { f.cleanup(); }
});
test("every HTTP filter including false, CIDR IPv4/IPv6, status classes and case-insensitive search", () => {
  const f = logFixture();
  try {
    f.write("http.log", [httpRaw(1), httpRaw(2, { clientIp: "2001:db8::5", status: "403", stopped: "1", uri: "/STOP", hostId: "dead:9", hostKind: "dead", userAgent: "Other" }), httpRaw(3, { status: "302", country: "ZZ" })]);
    for (const [filter, count] of [
      [{ from: "2026-11-20T04:00:02Z", to: "2026-11-20T04:00:02Z" }, 1], [{ ip: "203.0.113.0/24" }, 2],
      [{ ip: "2001:db8::/32" }, 1], [{ ip: "203.0.113.27" }, 2], [{ hostId: "9" }, 1], [{ hostId: "9", hostKind: "dead" }, 1], [{ hostId: "9", hostKind: "proxy" }, 0], [{ status: "4xx" }, 1],
      [{ status: "200" }, 1], [{ stopped: "true" }, 1], [{ stopped: "false" }, 2], [{ q: "sToP" }, 1], [{ q: "BROWSER" }, 2], [{ q: "EXAMPLE.TEST" }, 3],
    ] as const) expect(f.reader.read(filter).items).toHaveLength(count);
    const item = f.reader.read({ limit: 1 }).items[0]!;
    expect(item).toMatchObject({ time: "2026-11-20T04:00:03.000Z", country: null, requestTimeMs: 125, stopped: false, referer: "" });
  } finally { f.cleanup(); }
});
test("stream contract and filters, null fields and long HTTP fields are normalized", () => {
  const f = logFixture();
  try {
    f.write("stream.log", [streamRaw(1), streamRaw(2, { status: "502", streamId: "8", upstream: "-", protocol: "TCP" })]);
    expect(f.reader.read({ kind: "stream", streamId: "7", q: "192.0.2", ip: "2001:db8::/64", status: "2xx" }).items).toHaveLength(1);
    expect(f.reader.read({ kind: "stream", status: "502" }).items[0]).toMatchObject({ streamId: 8, protocol: "tcp", sessionTimeMs: 500, upstream: null, country: null });
    expect(parseAccessLine("http", Buffer.from(JSON.stringify(httpRaw(1, { uri: "a".repeat(3000), hostKind: "default", hostId: "0", upstreamStatus: "-", tls: "", country: "" }))))).toMatchObject({ hostId: null, hostKind: "default", upstreamStatus: null, country: null, tls: null, uri: "a".repeat(2048) });
  } finally { f.cleanup(); }
});
test("malformed and oversized lines spanning chunks are skipped and counted", () => {
  const f = logFixture();
  try {
    f.write("http.log", [httpRaw(1), "bad", "x".repeat(ACCESS_CHUNK_BYTES * 2), JSON.stringify({ ...httpRaw(2), bytesSent: "oops" }), httpRaw(3)]);
    const page = f.reader.read({}); expect(page.items).toHaveLength(2);
    expect(f.lines.join("")).toContain('"malformed":2'); expect(f.lines.join("")).toContain('"oversized":1');
  } finally { f.cleanup(); }
});
test("byte and clock budgets truncate with exact continuation, including oversized lines", () => {
  const f = logFixture();
  try {
    f.write("http.log", [httpRaw(1), "x".repeat(220000), httpRaw(2), httpRaw(3)]);
    const reader = createAccessLogReader({ files: f.files, dataDir: f.config.dataDir, logger: f.logger, settings: () => ({ ...LOGS_DEFAULTS }), maxBytes: 140000 });
    let page = reader.read({}), steps = 0; const seen: string[] = [];
    for (;;) {
      expect(page.scannedBytes).toBeLessThanOrEqual(140000);
      if (page.kind === "http") seen.push(...page.items.map((row) => row.uri));
      if (!page.nextCursor) break;
      expect(page.truncated).toBe(true); expect(++steps).toBeLessThan(10);
      page = reader.read({ cursor: page.nextCursor });
    }
    expect(seen).toEqual(["/path/3", "/path/2", "/path/1"]);
    let time = 0;
    const timed = createAccessLogReader({ files: f.files, dataDir: f.config.dataDir, logger: f.logger, settings: () => ({ ...LOGS_DEFAULTS }), now: () => time += 10, maxMs: 35 }).read({});
    expect(timed.truncated).toBe(true); expect(timed.nextCursor).not.toBeNull();
  } finally { f.cleanup(); }
});
test("active growth is snapshotted; a cursor follows rotation and ignores newly appended records", () => {
  const f = logFixture();
  try {
    f.write("http.log", rows(1, 5)); const first = f.reader.read({ limit: 2 });
    f.files.rename(join(f.directory, "http.log"), join(f.directory, "http-20261120T040005Z.log"));
    f.write("http.log", [httpRaw(5)]);
    const next = f.reader.read({ cursor: first.nextCursor! });
    if (next.kind === "http") expect(next.items.map((row) => row.uri)).toEqual(["/path/2", "/path/1"]);
    let appended = false;
    const files = { ...f.files, openReader(path: string) {
      if (!appended) { appended = true; f.write("http.log", [httpRaw(5), httpRaw(6)]); }
      return f.files.openReader(path);
    } };
    const growing = createAccessLogReader({ files, dataDir: f.config.dataDir, logger: f.logger, settings: () => ({ ...LOGS_DEFAULTS }) }).read({});
    if (growing.kind === "http") expect(growing.items.some((row) => row.uri === "/path/6")).toBe(false);
  } finally { f.cleanup(); }
});
test("cursors reject paths, bad offsets, wrong kinds and expired files with validation", () => {
  const f = logFixture();
  try {
    f.write("http.log", rows(1, 4)); const cursor = f.reader.read({ limit: 1 }).nextCursor!;
    const raw: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString());
    for (const patch of [{ file: "../../keys/master.key" }, { file: "/etc/passwd" }, { file: "http-20269999T999999Z.log" }, { offset: -1 }, { offset: 1e12 }, { kind: "stream" }]) {
      const invalid = Buffer.from(JSON.stringify({ ...raw as object, ...patch })).toString("base64url");
      expect(() => f.reader.read({ cursor: invalid })).toThrow();
    }
    expect(() => f.reader.read({ cursor: "garbage%" })).toThrow();
    f.files.remove(join(f.directory, "http.log")); expect(() => f.reader.read({ cursor })).toThrow("expired");
  } finally { f.cleanup(); }
});
test("files provably before from are skipped; both kinds count toward totalBytes; partial final lines are ignored", () => {
  const f = logFixture();
  try {
    f.write("http-20261119T040000Z.log", [httpRaw(0, { time: "2026-11-19T04:00:00Z" })]);
    f.write("http.log", [httpRaw(1)]); f.write("stream.log", [streamRaw(1)]);
    const page = f.reader.read({ from: "2026-11-20T00:00:00Z" }); expect(page.items).toHaveLength(1);
    expect(page.totalBytes).toBe(f.files.list(f.directory).reduce((sum, name) => sum + f.files.fileSize(join(f.directory, name)), 0));
    f.files.writeText(join(f.directory, "http.log"), JSON.stringify(httpRaw(1)) + "\n" + JSON.stringify(httpRaw(2)).slice(0, -5));
    expect(f.reader.read({}).items).toHaveLength(2);
  } finally { f.cleanup(); }
});

test("oversized corrupt first line cannot starve all subsequent cursor pages", () => {
  const f = logFixture();
  try {
    f.write("http.log", ["x".repeat(250000), httpRaw(1), httpRaw(2)]);
    const reader = createAccessLogReader({ files: f.files, dataDir: f.config.dataDir, logger: f.logger, settings: () => ({ ...LOGS_DEFAULTS }), maxBytes: 100000 });
    const page = reader.read({}); expect(page.items).toHaveLength(2); expect(page.oldestAt).toBeNull(); expect(page.truncated).toBe(true);
    let cursor = page.nextCursor, steps = 0;
    while (cursor) { cursor = reader.read({ cursor }).nextCursor; expect(++steps).toBeLessThan(10); }
  } finally { f.cleanup(); }
});
