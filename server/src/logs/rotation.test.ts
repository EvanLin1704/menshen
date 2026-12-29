import { expect, test } from "bun:test";
import { LOGS_DEFAULTS } from "@npc/shared";
import type { LogsSettings } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import { createLogger } from "../adapters/logger";
import { createAccessLogRotation } from "./rotation";
import type { RotationClock } from "./rotation";

function fixture(initial = new Date(2026, 10, 20, 23, 59, 50)) {
  let time = initial.getTime(), sequence = 0, reopens = 0, reopenOk = true;
  const timers = new Map<number, { at: number; callback: () => void }>();
  const clock: RotationClock = { now: () => new Date(time), setTimeout(callback, ms) { const key = ++sequence; timers.set(key, { at: time + ms, callback }); return key; }, clearTimeout(key) { timers.delete(key as number); } };
  const sizes = new Map<string, number>(), deleted: string[] = [], lines: string[] = [];
  const root = "/data/logs/access/", listeners = new Set<(sections: string[]) => void>();
  let settings: LogsSettings = { ...LOGS_DEFAULTS };
  const files = {
    resolve: (path: string) => path, mkdir() {}, chmodDirectory() {},
    exists: (path: string) => path === root.slice(0, -1) || sizes.has(path),
    fileSize: (path: string) => sizes.get(path) ?? 0,
    list: () => [...sizes.keys()].map((path) => path.slice(root.length)),
    rename(source: string, dest: string) { if (!sizes.has(source)) throw new Error("missing"); sizes.set(dest, sizes.get(source)!); sizes.delete(source); },
    writeText(path: string) { if (sizes.has(path)) throw new Error("exists"); sizes.set(path, 0); },
    remove(path: string) { if (path.endsWith("/http.log") || path.endsWith("/stream.log")) throw new Error("active deleted"); deleted.push(path.slice(root.length)); sizes.delete(path); },
  } as unknown as FileSystem;
  const rotation = createAccessLogRotation({ files, dataDir: "/data", clock, logger: createLogger("rotation-test", (line) => { lines.push(line); }),
    nginx: { reopen() { reopens++; return reopenOk; } }, settings: { read: () => ({ logs: settings }), onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; } } });
  return { rotation, sizes, deleted, timers, lines, put(name: string, size: number) { sizes.set(root + name, size); },
    reopens: () => reopens, reopen(ok: boolean) { reopenOk = ok; },
    settings(patch: Partial<LogsSettings>) { settings = { ...settings, ...patch }; for (const listener of listeners) listener(["logs"]); },
    advance(ms: number) {
      const until = time + ms;
      for (;;) {
        const next = [...timers].sort((a, b) => a[1].at - b[1].at).find(([, timer]) => timer.at <= until);
        if (!next) break;
        time = next[1].at; timers.delete(next[0]); next[1].callback();
      }
      time = until;
    },
  };
}
test("size trigger rotates 128 MiB, reopens and never overwrites a same-second rotation", () => {
  const f = fixture(); f.put("http.log", 128 * 1048576); f.rotation.check();
  expect(f.reopens()).toBe(1); expect([...f.sizes.keys()].filter((path) => /http-/.test(path))).toHaveLength(1);
  expect(f.sizes.get("/data/logs/access/http.log")).toBe(0);
  f.put("http.log", 129 * 1048576); f.rotation.check(); expect(f.reopens()).toBe(1);
  f.advance(1000); f.rotation.check(); expect(f.reopens()).toBe(2);
});
test("midnight timer fires at local 00:00, independently of minute checks and only once per day", () => {
  const f = fixture(); f.put("http.log", 3); f.put("stream.log", 2); f.rotation.start();
  try {
    f.advance(9999); expect(f.reopens()).toBe(0);
    f.advance(1); expect(f.reopens()).toBe(2);
    f.put("http.log", 3); f.advance(60000); expect(f.reopens()).toBe(2);
    f.advance(86400000 - 60000); expect(f.reopens()).toBe(3);
  } finally { f.rotation.stop(); }
  expect(f.timers.size).toBe(0);
});
test("failed reopen is retried while restarting; retention waits for descriptors to reopen", () => {
  const f = fixture(new Date(2026, 10, 20, 12)); f.put("http.log", 1025 * 1048576); f.reopen(false); f.rotation.start();
  try {
    expect(f.reopens()).toBe(1); expect(f.deleted).toHaveLength(0);
    f.advance(60000); expect(f.reopens()).toBe(2); expect(f.deleted).toHaveLength(0);
    f.reopen(true); f.advance(60000); expect(f.reopens()).toBe(3); expect(f.deleted).toHaveLength(1);
  } finally { f.rotation.stop(); }
});
test("startup retention removes files by timestamp age and oldest first across both kinds by size", () => {
  const f = fixture();
  f.put("http-20261101T000000Z.log", 1); f.put("http-20261118T000000Z.log", 600 * 1048576);
  f.put("stream-20261119T000000Z.log", 600 * 1048576); f.put("http.log", 5); f.put("unrelated.log", 1000 * 1048576);
  f.rotation.start(); f.rotation.stop();
  expect(f.deleted).toEqual(["http-20261101T000000Z.log", "http-20261118T000000Z.log"]);
  expect(f.sizes.has("/data/logs/access/http.log")).toBe(true); expect(f.sizes.has("/data/logs/access/unrelated.log")).toBe(true);
});
test("settings apply retention immediately even disabled, rotating active files before enforcing a smaller cap", () => {
  const f = fixture(); f.put("http.log", 50 * 1048576); f.put("stream.log", 50 * 1048576);
  f.put("http-20261118T000000Z.log", 10 * 1048576); f.rotation.start();
  try {
    f.settings({ enabled: false, maxTotalMiB: 64, retentionDays: 1 });
    expect(f.reopens()).toBe(2); expect(f.deleted.length).toBeGreaterThanOrEqual(2);
    expect(f.sizes.get("/data/logs/access/http.log")).toBe(0); expect(f.sizes.get("/data/logs/access/stream.log")).toBe(0);
    expect([...f.sizes.values()].reduce((sum, size) => sum + size, 0)).toBeLessThanOrEqual(64 * 1048576);
  } finally { f.rotation.stop(); }
});
