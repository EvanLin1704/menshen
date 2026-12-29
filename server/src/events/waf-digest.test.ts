import { expect, test } from "bun:test";
import { CliAlertsSchema, CscliOutputLimitError } from "../crowdsec/cscli";
import alertsFixture from "../crowdsec/fixtures/alerts.json";
import decisionsFixture from "../crowdsec/fixtures/decisions.json";
import { setupFixture } from "../certs/testing/fixture";
import { createEventBus } from "./bus";
import { createWafDigest } from "./waf-digest";
import type { DigestClock } from "./waf-digest";
import { createCrowdsecArea } from "../crowdsec/area";
import { wafDigest } from "./emitters";
import { eventText } from "@npc/shared";

const alerts = CliAlertsSchema.parse(alertsFixture), decisionAlerts = CliAlertsSchema.parse(decisionsFixture);
const decisions = decisionAlerts.flatMap((alert) => (alert.decisions ?? []).map((row) => ({ id: row.id, origin: row.origin,
  scope: row.scope, value: row.value, reason: row.scenario, type: row.type, eventsCount: alert.events_count,
  expiration: row.duration, simulated: row.simulated ?? false, alertId: alert.id })));

for (const capped of [false, true]) {
  test(`digest queries its own period with a 2000 bound and reports truncation (output cap: ${capped})`, async () => {
    const f = setupFixture();
    const queries: unknown[] = [], counts: unknown[] = [];
    try {
      const fixture = Array.from({ length: 2000 }, (_, i) => ({ ...alerts[0]!, id: i + 1,
        meta: [{ key: "display-only", value: "x".repeat(5000) }] }));
      expect(Buffer.byteLength(JSON.stringify(fixture))).toBeGreaterThan(8 * 1024 * 1024);
      const collector = createWafDigest({ settings: { read: () => ({ notifications: { wafDigest: true } }) }, logger: f.logger, now: f.now,
        cscli: { alertsQuery(query) { queries.push(query); return capped ? Promise.reject(new CscliOutputLimitError()) : Promise.resolve(fixture); },
          alertsCount(query) { counts.push(query); return Promise.resolve(5000); }, decisionsRaw(query) {
            expect(query).toEqual({ sinceSeconds: 86400 }); return Promise.resolve(decisions);
          } } });
      const since = new Date(f.now().getTime() - 86400000);
      const summary = await collector.collect(since);
      expect(queries).toEqual(capped ? [{ limit: 2000, sinceSeconds: 86400 }, { limit: 500, sinceSeconds: 86400 }] : [{ limit: 2000, sinceSeconds: 86400 }]);
      expect(counts).toEqual([{ sinceSeconds: 86400 }]);
      expect(summary).toMatchObject({ truncated: true, totalAlerts: 5000 });
      expect(summary.blocksPerHost).toEqual(capped ? [] : [{ host: "acceptance.test", blocks: 2000 }]);
      expect(summary.newDecisions).toBe(1);
      const event = wafDigest(summary);
      expect(event.data).toMatchObject({ truncated: true, totalAlerts: 5000 });
      expect(eventText("waf_digest", event.data!, "zh-TW").body).toContain("只依最新的部分告警統計");
      expect(eventText("waf_digest", event.data!, "en").body).toContain("newest alerts only");
      expect(event.body).toContain("Total alerts in the period: 5000");
    } finally { f.cleanup(); }
  });
}

test("digest propagates ordinary query failures instead of treating them as truncation", async () => {
  const f = setupFixture();
  try {
    const collector = createWafDigest({ settings: { read: () => ({ notifications: { wafDigest: true } }) }, logger: f.logger, now: f.now,
      cscli: { alertsQuery: () => Promise.reject(new Error("ordinary failure")),
        alertsCount: () => { throw new Error("Unexpected raw count"); }, decisionsRaw: () => Promise.resolve([]) } });
    expect(await collector.collect(new Date(f.now().getTime() - 86400000)).catch(String)).toContain("ordinary failure");
  } finally { f.cleanup(); }
});
test("collector reads fake cscli AppSec details, counts requests per host, ranks bans, and filters/dedupes the period", async () => {
  const f = setupFixture(); let calls = 0;
  try {
    const decision = decisions[0]!;
    const cscli = {
      alertsCount: () => { throw new Error("Unexpected raw count"); }, alertsQuery: () => { calls++; return Promise.resolve([...alerts, ...alerts,
        { ...decisionAlerts[0]!, meta: [{ key: "target_host", value: "acceptance.test" }] },
        { ...alerts[0]!, id: 20, created_at: "2026-10-28T00:00:00Z" },
        { ...alerts[0]!, id: 21, created_at: f.now().toISOString() },
        { ...alerts[0]!, id: 22, created_at: "invalid date" }]); },
      decisionsRaw: (query: unknown) => { calls++; expect(query).toEqual({ sinceSeconds: 129600 }); return Promise.resolve([decision, decision,
        { ...decision, id: 2, value: "198.51.100.8", type: "captcha" },
        { ...decision, id: 3, simulated: true }, { ...decision, id: 4 }]); },
    };
    const collector = createWafDigest({ cscli, settings: { read: () => ({ notifications: { wafDigest: true } }) }, logger: f.logger, now: f.now });
    const summary = await collector.collect(new Date("2026-10-29T00:00:00Z"));
    expect(calls).toBe(2);
    expect(summary).toEqual({ since: "2026-10-29T00:00:00.000Z", until: f.now().toISOString(),
      blocksPerHost: [{ host: "acceptance.test", blocks: 2 }], topBannedSources: [{ source: "198.51.100.9", decisions: 2 }], newDecisions: 3, truncated: false, totalAlerts: 3 });
    expect(JSON.stringify(summary)).not.toContain("User-Agent"); expect(JSON.stringify(summary)).not.toContain("jndi");
    expect(await collector.collect(new Date("invalid")).then(() => "", (error: unknown) => String(error))).toContain("Invalid WAF digest period");
    expect(await collector.collect(new Date(f.now().getTime() + 1)).then(() => "", (error: unknown) => String(error))).toContain("Invalid WAF digest period");
  } finally { f.cleanup(); }
});

test("disabled digest performs no cscli reads; hostile hosts are bounded and controls stripped", async () => {
  const f = setupFixture(); let enabled = false, calls = 0;
  try {
    const hostile = "\u0000\u001b\n\t\u202e" + "X".repeat(1000);
    const collector = createWafDigest({ settings: { read: () => ({ notifications: { wafDigest: enabled } }) }, logger: f.logger, now: f.now,
      cscli: { alertsCount: () => { throw new Error("Unexpected raw count"); }, alertsQuery: () => { calls++; return Promise.resolve([{ ...alerts[0]!, events: [{ timestamp: "ignored", meta: [
        { key: "target_fqdn", value: JSON.stringify([hostile]) }, { key: "uri", value: "private URL" },
      ] }], meta: [] }]); }, decisionsRaw: () => { calls++; return Promise.resolve([]); } } });
    expect((await collector.collect(new Date("2026-10-29T00:00:00Z"))).blocksPerHost).toEqual([]); expect(calls).toBe(0);
    enabled = true;
    expect((await collector.collect(new Date("2026-10-29T00:00:00Z"))).blocksPerHost).toEqual([{ host: "x".repeat(253), blocks: 1 }]);
    expect(calls).toBe(2);
  } finally { f.cleanup(); }
});

test("daily fallback schedules without ports/network, emits once per day across restart, honours setting changes and stops", async () => {
  const f = setupFixture(); let enabled = true, callback: (() => void) | undefined, delay = 0, cleared = 0, reads = 0;
  const clock: DigestClock = { setTimeout(fn, ms) { callback = fn; delay = ms; return 123; }, clearTimeout() { cleared++; } };
  const events = createEventBus({ db: f.db, logger: f.logger, now: f.now });
  const deps = { events, clock, logger: f.logger, now: f.now,
    settings: { read: () => ({ notifications: { wafDigest: enabled } }) },
    cscli: { alertsCount: () => { throw new Error("Unexpected raw count"); }, alertsQuery: () => { reads++; return Promise.resolve(alerts); }, decisionsRaw: () => Promise.resolve(decisions) } };
  const collector = createWafDigest(deps);
  try {
    collector.start(); collector.start(); expect(delay).toBe(12 * 3600000);
    f.setTime(new Date("2026-10-31T00:00:00Z")); callback!(); await collector.check();
    expect(reads).toBe(1);
    const first = events.list({ page: 1, perPage: 50, type: "waf_digest" });
    expect(first.total).toBe(1); expect(first.items[0]).toMatchObject({ key: "waf_digest:waf:2026-10-31", occurrences: 1, delivery: "digest" });
    await collector.check(); expect(reads).toBe(1);
    const restarted = createWafDigest(deps); restarted.start(); await restarted.check(); await restarted.stop(); expect(reads).toBe(1);
    enabled = false; f.setTime(new Date("2026-11-01T00:00:00Z")); await collector.check(); expect(reads).toBe(1);
    enabled = true; await collector.check(); expect(reads).toBe(2); expect(events.list({ page: 1, perPage: 50, type: "waf_digest" }).total).toBe(2);
    await collector.stop(); expect(cleared).toBeGreaterThanOrEqual(1);
    f.setTime(new Date("2026-11-02T00:00:00Z")); callback!(); await collector.check();
    expect(events.list({ page: 1, perPage: 50, type: "waf_digest" }).total).toBe(2);
  } finally { await collector.stop(); f.cleanup(); }
});

test("fallback logs collection/bus failures safely, serializes collection, and suppresses emission after shutdown or disabled setting", async () => {
  const f = setupFixture();
  const events = createEventBus({ db: f.db, logger: f.logger, now: f.now });
  let enabled = true, fail = true, finish!: () => void, reads = 0;
  const collector = createWafDigest({ events, logger: f.logger, now: f.now,
    clock: { setTimeout: () => 1, clearTimeout() {} }, settings: { read: () => ({ notifications: { wafDigest: enabled } }) },
    cscli: { alertsCount: () => { throw new Error("Unexpected raw count"); }, async alertsQuery() {
      reads++; if (fail) throw new Error("private cscli output");
      await new Promise<void>((resolve) => { finish = resolve; }); return alerts;
    }, decisionsRaw: () => Promise.resolve(decisions) } });
  try {
    collector.start(); await collector.check(); expect(f.logs.join(" ")).toContain("WAF digest collection failed");
    expect(f.logs.join(" ")).not.toContain("private cscli output");
    fail = false;
    const pending = collector.check(), concurrent = collector.check(); expect(pending).toBe(concurrent);
    enabled = false; finish(); await pending;
    expect(events.list({ page: 1, perPage: 50 }).total).toBe(0);
    enabled = true;
    const stopping = collector.check(); const stopped = collector.stop(); finish(); await stopped; await stopping;
    expect(events.list({ page: 1, perPage: 50 }).total).toBe(0); expect(reads).toBe(3);
    const broken = createWafDigest({ events: { ...events, emit() { throw new Error("private bus failure"); } }, logger: f.logger, now: f.now,
      clock: { setTimeout: () => 1, clearTimeout() {} }, settings: { read: () => ({ notifications: { wafDigest: true } }) },
      cscli: { alertsCount: () => { throw new Error("Unexpected raw count"); }, alertsQuery: () => Promise.resolve(alerts), decisionsRaw: () => Promise.resolve(decisions) } });
    broken.start(); await broken.check(); await broken.stop();
    expect(f.logs.join(" ")).toContain("Event emission failed"); expect(f.logs.join(" ")).not.toContain("private bus failure");
  } finally { await collector.stop(); f.cleanup(); }
});

test("CrowdSec area exposes the collector on its existing cscli and settings dependencies", async () => {
  const f = setupFixture(); let calls = 0;
  const area = createCrowdsecArea({ db: f.db, files: f.files, paths: f.config, secrets: f.secrets, logger: f.logger, now: f.now,
    events: createEventBus({ db: f.db, logger: f.logger, now: f.now }), settings: { read: () => ({ notifications: { wafDigest: true } }) },
    nginx: { reopen: () => true }, processes: { run() { throw new Error("CrowdSec uses cancellable child observation"); }, start(argv) {
      calls++; return { pid: 1, kill() {}, exited: Promise.resolve({ exitCode: 0, stdout: argv[4] === "raw" ?
        "id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n1,cscli,Ip:198.51.100.9,integration,ban,,,1,1m59s,false,6\n" : JSON.stringify(alertsFixture),
        stderr: "", durationMs: 1, stdoutTruncated: false, stderrTruncated: false }) };
    } } });
  try {
    expect((await area.wafDigest!.collect(new Date("2026-10-29T00:00:00Z")))).toMatchObject({ blocksPerHost: [{ host: "acceptance.test", blocks: 2 }], newDecisions: 1 });
    expect(calls).toBe(2);
  } finally { await area.stop(); f.cleanup(); }
});
