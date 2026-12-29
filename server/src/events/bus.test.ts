import { expect, test } from "bun:test";
import { join } from "node:path";
import { openDatabase } from "../adapters/sqlite";
import { createTestLayout } from "../testing/fixtures";
import { migrateCore } from "../main";
import { createEventBus, eventKey } from "./bus";

const logger = { info() {}, warn() {}, error() {}, debug() {} };
function fixture(now = new Date("2026-10-30T10:00:00.000Z")) {
  const layout = createTestLayout(); const db = openDatabase(join(layout.config.dataDir, "events.sqlite"), layout.files); migrateCore(db);
  const clock = { now }; const bus = createEventBus({ db, now: () => clock.now, logger });
  return { db, bus, clock, cleanup() { db.close(); layout.cleanup(); } };
}

test("one row per key per day: repeats bump occurrences, subscribers see fresh then repeated", () => {
  const f = fixture();
  try {
    const seen: [number, boolean][] = []; const off = f.bus.subscribe((event, fresh) => seen.push([event.id, fresh]));
    const first = f.bus.emit({ type: "advisory", severity: "high", title: "CVE-2026-1 affects nginx", subject: "nginx", data: { id: "CVE-2026-1" } });
    const second = f.bus.emit({ type: "advisory", severity: "critical", title: "CVE-2026-1 affects nginx", subject: "nginx" });
    expect(second.id).toBe(first.id); expect(second.occurrences).toBe(2); expect(second.severity).toBe("critical"); expect(second.delivery).toBe("immediate");
    expect(first.key).toBe(eventKey("advisory", "nginx", f.clock.now));
    const other = f.bus.emit({ type: "advisory", severity: "high", title: "CVE-2026-2 affects openssl", subject: "openssl" });
    expect(other.id).not.toBe(first.id);
    f.clock.now = new Date("2026-10-31T00:00:01.000Z");
    expect(f.bus.emit({ type: "advisory", severity: "high", title: "again", subject: "nginx" }).id).not.toBe(first.id);
    expect(seen).toEqual([[first.id, true], [first.id, false], [other.id, true], [first.id + 2, true]]);
    off(); f.bus.emit({ type: "test", severity: "low", title: "silent" }); expect(seen).toHaveLength(4);
  } finally { f.cleanup(); }
});

test("list filters and pages, bodies are bounded and control characters are stripped, handler failures are isolated", () => {
  const f = fixture();
  try {
    f.bus.subscribe(() => { throw new Error("boom"); });
    const big = f.bus.emit({ type: "waf_digest", severity: "low", title: "digest\u0007 with bell", body: "x".repeat(5000), data: { blob: "y".repeat(20000) } });
    expect(big.title).toBe("digest with bell"); expect(big.body).toHaveLength(4000); expect(big.data).toEqual({ truncated: true, bytes: expect.any(Number) });
    f.bus.emit({ type: "config_drift", severity: "high", title: "drift", subject: "generation 3" });
    const page = f.bus.list({ page: 1, perPage: 50, severity: "high" });
    expect(page.total).toBe(1); expect(page.items[0]?.type).toBe("config_drift");
    expect(f.bus.list({ page: 1, perPage: 1 }).items).toHaveLength(1); expect(f.bus.list({ page: 1, perPage: 50, type: "test" }).total).toBe(0);
    expect(f.bus.get(big.id)?.id).toBe(big.id); expect(f.bus.get(9999)).toBeNull();
  } finally { f.cleanup(); }
});
