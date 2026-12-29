import { expect, test } from "bun:test";
import { join } from "node:path";
import { StreamMutationResponseSchema } from "@npc/shared";
import { createLogger } from "../adapters/logger";
import type { RawDecision } from "../crowdsec/decisions-csv";
import { STREAM_BANS_HEADER } from "../nginx/render/stream-bans";
import { createStreamBansRefresher } from "./stream-bans";
import type { StreamBansClock, StreamBansTimer } from "./stream-bans";
import { securityFixture } from "./testing";

const MINUTE = 60_000;
const row = (id: number): RawDecision => ({ id, alertId: id, value: `192.0.2.${id}`, scope: "Ip", type: "ban", expiration: "1h",
  simulated: false, eventsCount: 1, origin: "crowdsec", reason: "test" });
class Clock implements StreamBansClock {
  time = 0;
  timers = new Map<StreamBansTimer, { at: number; callback: () => void }>();
  now = () => this.time;
  setTimeout(callback: () => void, ms: number) {
    const timer = { unref() {} }; this.timers.set(timer, { at: this.time + ms, callback }); return timer;
  }
  clearTimeout(timer: StreamBansTimer) { this.timers.delete(timer); }
  async advance(ms: number) {
    const until = this.time + ms;
    for (;;) {
      const next = [...this.timers].sort((a, b) => a[1].at - b[1].at)[0];
      if (!next || next[1].at > until) break;
      this.time = next[1].at; this.timers.delete(next[0]); next[1].callback();
      for (let i = 0; i < 30; i++) await Promise.resolve();
    }
    this.time = until;
  }
}
function fixture() {
  const clock = new Clock(), reads: number[] = [], applies: { time: number; content: string }[] = [], logs: string[] = [];
  let crowdsec = true, stream = true, fail = false, failApply = false, content = STREAM_BANS_HEADER;
  let rows = [row(1)];
  const refresher = createStreamBansRefresher({ clock, active: () => crowdsec && stream, logger: createLogger("test", (line) => logs.push(line)),
    cscli: { decisionsRaw(filters, signal) {
      expect(filters).toEqual({ type: "ban" }); expect(signal?.aborted).toBe(false); reads.push(clock.time);
      return fail ? Promise.reject(new Error("private failure")) : Promise.resolve(rows);
    } },
    engine: { applyStreamBans(next) {
      if (failApply) return Promise.reject(new Error("nginx rejected"));
      if (next === content) return Promise.resolve(false);
      applies.push({ time: clock.time, content: next }); content = next; return Promise.resolve(true);
    } },
  });
  return { clock, reads, applies, logs, refresher,
    rows: (next: RawDecision[]) => { rows = next; }, crowdsec: (enabled: boolean) => { crowdsec = enabled; },
    stream: (enabled: boolean) => { stream = enabled; }, fail: (value: boolean) => { fail = value; }, failApply: (value: boolean) => { failApply = value; } };
}

test("stream refresher stays idle without opted-in enabled streams or with CrowdSec disabled", async () => {
  const f = fixture();
  try {
    f.stream(false); await f.refresher.start(); await f.clock.advance(10 * MINUTE);
    expect(f.reads).toEqual([]); expect(f.clock.timers.size).toBe(0);
    f.stream(true); f.crowdsec(false); await f.refresher.refresh();
    expect(f.reads).toEqual([]); expect(f.clock.timers.size).toBe(0);
    f.crowdsec(true); await f.refresher.refresh();
    expect(f.reads).toHaveLength(1); expect(f.clock.timers.size).toBe(1);
    f.stream(false); await f.refresher.refresh();
    expect(f.clock.timers.size).toBe(0);
    await f.clock.advance(10 * MINUTE); expect(f.reads).toHaveLength(1);
  } finally { await f.refresher.stop(); }
});

test("stream refresher reads every minute and bounds changed applies to five minutes", async () => {
  const f = fixture();
  try {
    await f.refresher.start(); await f.refresher.start();
    expect(f.applies.map((item) => item.time)).toEqual([0]);
    f.rows([row(2)]);
    await f.clock.advance(5 * MINUTE - 1);
    expect(f.reads).toEqual([0, MINUTE, 2 * MINUTE, 3 * MINUTE, 4 * MINUTE]);
    expect(f.applies).toHaveLength(1);
    await f.clock.advance(1);
    expect(f.applies.map((item) => item.time)).toEqual([0, 5 * MINUTE]);
    await f.clock.advance(6 * MINUTE); expect(f.applies).toHaveLength(2);
    f.rows([row(3)]); await f.clock.advance(MINUTE);
    expect(f.applies.map((item) => item.time)).toEqual([0, 5 * MINUTE, 12 * MINUTE]);
    await f.refresher.stop(); expect(f.clock.timers.size).toBe(0);
    await f.clock.advance(10 * MINUTE); expect(f.reads).toHaveLength(13);
  } finally { await f.refresher.stop(); }
});

test("immediate refresh bypasses the five-minute bound and outage warnings occur once until recovery", async () => {
  const f = fixture();
  try {
    await f.refresher.start(); f.rows([row(2)]); await f.refresher.refresh();
    expect(f.applies).toHaveLength(2);
    f.rows([]); await f.refresher.refresh(); expect(f.applies.at(-1)?.content).toBe(STREAM_BANS_HEADER);
    f.fail(true); await f.clock.advance(3 * MINUTE);
    expect(f.logs).toHaveLength(1); expect(f.logs.join()).not.toContain("private failure");
    f.fail(false); await f.clock.advance(MINUTE);
    f.failApply(true); f.rows([row(3)]); await f.refresher.refresh(); await f.clock.advance(MINUTE);
    expect(f.logs).toHaveLength(2);
    f.failApply(false); await f.clock.advance(MINUTE); expect(f.applies.at(-1)?.content).toContain("deny 192.0.2.3;");
  } finally { await f.refresher.stop(); }
});

test("stream refresher aborts an in-flight read and drains queued refreshes on shutdown", async () => {
  const clock = new Clock(), logs: string[] = [];
  let signal: AbortSignal | undefined, reads = 0, applies = 0;
  const refresher = createStreamBansRefresher({ clock, active: () => true, logger: createLogger("test", (line) => logs.push(line)),
    cscli: { decisionsRaw(_filters, abort) { reads++; signal = abort; return new Promise((_resolve, reject) => {
      abort?.addEventListener("abort", () => reject(new Error("cancelled")), { once: true });
    }); } }, engine: { applyStreamBans() { applies++; return Promise.resolve(true); } } });
  const start = refresher.start(); await Promise.resolve(); const queued = refresher.refresh();
  await refresher.stop(); await start; await queued;
  expect(signal?.aborted).toBe(true); expect(reads).toBe(1); expect(applies).toBe(0);
  expect(clock.timers.size).toBe(0); expect(logs).toEqual([]);
});

test("a failed immediate refresh retries next minute even inside the five-minute bound", async () => {
  const f = fixture();
  try {
    await f.refresher.start(); f.rows([]); f.failApply(true);
    await f.refresher.refresh(); expect(f.applies).toHaveLength(1); expect(f.logs).toHaveLength(1);
    f.failApply(false); await f.clock.advance(MINUTE);
    expect(f.applies.map((item) => item.time)).toEqual([0, MINUTE]);
    expect(f.applies.at(-1)?.content).toBe(STREAM_BANS_HEADER);
  } finally { await f.refresher.stop(); }
});

test("wired stream mutations refresh after engine apply; decision add/delete/unban update streams immediately", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(); await f.areas.security.streamBans.start();
    const input = { incomingPort: 19022, forwardingHost: "127.0.0.1", forwardingPort: 22, tcpForwarding: true, udpForwarding: true, enabled: true };
    const created = await admin.request("/streams", "POST", input); expect(created.status).toBe(201);
    const stream = StreamMutationResponseSchema.parse(await created.json());
    expect(stream.item).toMatchObject({ allowedSources: [], crowdsecBans: true, geoMode: "off", geoCountries: [] });
    const path = join(f.config.dataDir, "nginx/stream-bans.conf"), read = () => f.files.readText(path);
    expect(read()).toContain("deny ");
    const banned = "203.0.113.55";
    const add = await admin.request("/security/decisions", "POST", { value: banned, type: "ban", duration: "1h", reason: "S1" });
    expect(add.status).toBe(201); expect(read()).toContain(`deny ${banned};`);
    const id = f.db.query("SELECT count(*) AS count FROM config_generations");
    expect((await admin.request("/security/decisions/unban", "POST", { value: banned })).status).toBe(204);
    expect(read()).not.toContain(banned);
    const addAgain = await admin.request("/security/decisions", "POST", { value: banned, type: "ban", duration: "1h", reason: "S1" });
    expect(addAgain.status).toBe(201);
    const decision = (await f.areas.security.decisions.all()).find((row) => row.value === banned)!;
    expect((await admin.request(`/security/decisions/${decision.id}`, "DELETE")).status).toBe(204);
    expect(read()).not.toContain(banned);
    expect(f.db.query("SELECT count(*) AS count FROM config_generations")).toEqual(id);
    const refreshReads = () => f.commands.filter((args) => args.join(" ") === "decisions list --limit=0 --type=ban").length;
    const before = refreshReads();
    expect((await admin.request(`/streams/${stream.item.id}`, "PATCH", { ...input, geoMode: "deny", geoCountries: [] })).status).toBe(400);
    const update = await admin.request(`/streams/${stream.item.id}`, "PATCH", { ...input, allowedSources: ["::1", "::1"], crowdsecBans: true, geoMode: "allow", geoCountries: ["TW"] });
    expect(update.status).toBe(200);
    expect(StreamMutationResponseSchema.parse(await update.json()).item).toMatchObject({ allowedSources: ["::1"], geoMode: "allow", geoCountries: ["TW"] });
    expect(refreshReads()).toBe(before + 1);
    expect((await admin.request(`/streams/${stream.item.id}/disable`, "POST")).status).toBe(200);
    expect(refreshReads()).toBe(before + 1);
    await f.cli.decisionsAdd({ value: banned, type: "ban", duration: "1h", reason: "S1" });
    expect((await admin.request(`/streams/${stream.item.id}/enable`, "POST")).status).toBe(200);
    expect(refreshReads()).toBe(before + 2); expect(read()).toContain(banned);
    expect((await admin.request(`/streams/${stream.item.id}`, "DELETE")).status).toBe(200);
    const afterDelete = refreshReads();
    await f.areas.security.streamBans.refresh(); expect(refreshReads()).toBe(afterDelete);
  } finally { await f.areas.security.streamBans.stop(); f.cleanup(); }
});
