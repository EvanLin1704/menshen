import { expect, test } from "bun:test";
import { join } from "node:path";
import { readSecuritySettings } from "../settings/service";
import { createHub } from "../security/hub";
import { createGeoip } from "../security/geoip";
import { createTrustedProxies } from "../security/trustedProxies";
import { upgradeHub } from "../crowdsec/hub";
import { createCscli } from "../crowdsec/cscli";
import { createIntelStore } from "../intel/store";
import { sources } from "../intel/sources";
import { mmdbFixture, securityFixture } from "../security/testing";
import type { Fetch } from "../security/common";
import type { ApplyResult } from "@npc/shared";
import { createUpdateOperations } from "./operations";
import { createUpdatesScheduler } from "./scheduler";
import { updatesFixture } from "./testing";

function hubFixture() {
  const f = updatesFixture();
  const root = f.config.crowdsecDir, rule = join(root, "hub/rule.yaml");
  f.files.mkdir(join(root, "hub")); f.files.writeText(rule, "1");
  const store = createIntelStore(f.db, f.now);
  let index = false, upgraded = false, bad = false, reloads = 0, invalidations = 0;
  const calls: string[] = [];
  const cscli = createCscli({ paths: f.config, processes: { run(argv) {
    const command = argv.slice(5).join(" "); calls.push(command);
    let stdout = "{}";
    if (command === "hub list") stdout = JSON.stringify({ "appsec-rules": [
      { name: "crowdsecurity/rule", local_version: f.files.readText(rule), version: index ? "2" : "1", installed: true,
        up_to_date: f.files.readText(rule) === (index ? "2" : "1") },
      ...(index && upgraded ? [{ name: "crowdsecurity/vpatch-CVE-2026-12345", version: "1", local_version: "1", installed: true, up_to_date: true }] : []),
    ] });
    if (command === "hub update") index = true;
    if (command === "hub upgrade") { upgraded = !bad; f.files.writeText(rule, bad ? "broken" : "2"); }
    return Promise.resolve({ exitCode: 0, stdout, stderr: "", durationMs: 0, stdoutTruncated: false, stderrTruncated: false });
  } } });
  const hub = createHub({ ...f, root, invalidate: () => { invalidations++; }, crowdsec: { cscli,
    upgradeHub: () => upgradeHub({ files: f.files, root, cscli, metadata: readSecuritySettings(f.db).hub,
      save: (value) => f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.hub'", [JSON.stringify(value)]),
      validate: () => Promise.resolve(!bad), reload: () => { reloads++; return Promise.resolve(true); }, healthy: () => Promise.resolve(true) }) } });
  const abort = new AbortController();
  const fetcher: Fetch = () => { throw new Error("Network forbidden"); };
  const security = { hub, ips: { update: () => Promise.reject(new Error("IPS disabled in hub fixture")), enabled: () => false }, geoip: createGeoip({ ...f, dataDir: f.config.dataDir, fetch: fetcher, signal: abort.signal }),
    trustedProxies: createTrustedProxies({ ...f, dataDir: f.config.dataDir, fetch: fetcher, signal: abort.signal }) };
  const operations = createUpdateOperations({ ...f, security, intel: { store, refresh() {} }, dataDir: f.config.dataDir,
    engine: { apply: () => Promise.resolve({ generationId: null, status: "unchanged" }) } });
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24, autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: false } } }, () => {});
  return { ...f, security, store, operations, calls, rule, reloads: () => reloads, invalidations: () => invalidations, bad() { bad = true; } };
}

test("clock-driven hub cycle uses the real shared lock/snapshot path, emits CVE/apply events and writes a system audit", async () => {
  const f = hubFixture(), scheduler = createUpdatesScheduler(f);
  try {
    scheduler.start(); await f.advance(3600000);
    expect(f.calls).toContain("hub update"); expect(f.calls).toContain("hub upgrade");
    expect(f.files.readText(f.rule)).toBe("2"); expect(f.reloads()).toBe(1); expect(f.invalidations()).toBe(2);
    expect(f.files.list(join(f.config.crowdsecDir, "snapshots")).some((name) => name.startsWith("hub-"))).toBe(true);
    expect(f.db.query("SELECT type, severity FROM events ORDER BY id")).toEqual([
      { type: "hub_rules_updated", severity: "high" }, { type: "data_update_applied", severity: "low" },
    ]);
    expect(f.db.query("SELECT actor_type, action FROM audit_log")).toEqual([{ actor_type: "system", action: "updates.auto_apply.hub" }]);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("a bad hub candidate restores its native snapshot and produces a rollback event/audit through the timer", async () => {
  const f = hubFixture(), scheduler = createUpdatesScheduler(f); f.bad();
  try {
    scheduler.start(); await f.advance(3600000);
    expect(f.files.readText(f.rule)).toBe("1"); expect(f.reloads()).toBe(1);
    expect(f.db.query("SELECT type FROM events")).toEqual([{ type: "data_update_rolled_back" }]);
    expect(f.db.query("SELECT diff FROM audit_log")[0]?.diff).toContain('"outcome":"rolled_back"');
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("unchanged hub index does not upgrade, while a pending installed-rule upgrade still does", async () => {
  const f = hubFixture();
  try {
    await f.operations.hub(new AbortController().signal);
    f.calls.length = 0;
    expect((await f.operations.hub(new AbortController().signal)).outcome).toBe("unchanged");
    expect(f.calls).not.toContain("hub upgrade");
    f.files.writeText(f.rule, "1");
    expect((await f.operations.hub(new AbortController().signal)).outcome).toBe("applied");
    expect(f.calls).toContain("hub upgrade");
  } finally { f.cleanup(); }
});

test("an automatic hub operation respects the same lock while a manual upgrade is running", async () => {
  const f = hubFixture();
  try {
    const manual = f.security.hub.operate(true);
    const result = await f.operations.hub(new AbortController().signal).catch((error: unknown) => error);
    expect(result).toMatchObject({ status: 409, code: "conflict" });
    await manual;
  } finally { f.cleanup(); }
});

test("clock-driven native Cloudflare refresh emits apply/failure events and system audits, suppressing unchanged events", async () => {
  const f = hubFixture(); let fail = false, downloads = 0;
  const proxies = createTrustedProxies({ ...f, dataDir: f.config.dataDir, signal: new AbortController().signal,
    fetch: (url) => { downloads++; if (fail) throw new Error("private-provider-secret");
      return Promise.resolve(new Response(url.endsWith("v4") ? "192.0.2.0/24" : "2001:db8::/32")); } });
  const operations = createUpdateOperations({ ...f, security: { ...f.security, trustedProxies: proxies },
    intel: { store: f.store, refresh() {} }, dataDir: f.config.dataDir,
    engine: { apply: () => Promise.resolve({ generationId: null, status: "unchanged" }) } });
  const toggle = (on: boolean) => f.settings.patch({ updates: { autoApply: { hubRules: false, geoip: false, cloudflare: on, ipsRules: false } } }, () => {});
  toggle(true);
  const scheduler = createUpdatesScheduler({ ...f, operations });
  try {
    scheduler.start(); await f.advance(5 * 60000);
    expect(downloads).toBe(2);
    expect(f.db.query("SELECT type FROM events")).toEqual([{ type: "data_update_applied" }]);
    toggle(false); await f.advance(60000); toggle(true); await f.advance(60000);
    expect(downloads).toBe(4); expect(f.db.query("SELECT * FROM events")).toHaveLength(1);
    fail = true; toggle(false); await f.advance(60000); toggle(true); await f.advance(60000);
    expect(f.db.query("SELECT type FROM events ORDER BY id")).toEqual([{ type: "data_update_applied" }, { type: "data_update_rolled_back" }]);
    expect(f.db.query("SELECT actor_type FROM audit_log WHERE action = 'updates.auto_apply.cloudflare'"))
      .toEqual([{ actor_type: "system" }, { actor_type: "system" }, { actor_type: "system" }]);
    expect(f.lines.join("")).not.toContain("private-provider-secret");
  } finally { await scheduler.stop(); f.cleanup(); }
});

function publishGeoip(f: Awaited<ReturnType<typeof securityFixture>>, edition = "2026-10") {
  const store = f.areas.intel.store;
  store.syncSources(sources(f.now(), null).filter((source) => source.kind === "dbip"));
  const source = store.source("dbip")!;
  store.saveSource({ ...source, lastStatus: "ok", lastModified: "Thu, 01 Oct 2026 00:00:00 GMT", lastCheckedAt: f.now().toISOString() });
  store.upsertRelease({ component: "geoip", version: edition, publishedAt: "2026-10-01T00:00:00.000Z", url: source.url }, "unknown");
}

test("GeoIP waits for a published newer intel edition, validates/activates through T2.5 and renders nginx", async () => {
  let downloads = 0;
  const f = await securityFixture(() => { downloads++; return Promise.resolve(new Response(Bun.gzipSync(new Uint8Array(mmdbFixture())))); });
  f.areas.settings.patch({ security: { geoip: { enabled: true } } }, () => {});
  const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, engine: f.areas.engine, dataDir: f.config.dataDir });
  try {
    expect((await operations.geoip(new AbortController().signal)).outcome).toBe("unchanged"); expect(downloads).toBe(0);
    publishGeoip(f);
    expect(await operations.geoip(new AbortController().signal)).toEqual({ outcome: "applied", edition: "2026-10" });
    expect(downloads).toBe(1); expect(f.areas.security.geoip.status()).toMatchObject({ available: true, edition: "2026-10" });
    const current = f.files.readlink(join(f.config.dataDir, "nginx/current"));
    expect(f.files.readText(join(f.config.dataDir, "nginx", current, "http/01-security.conf"))).toContain("geoip2");
    expect((await operations.geoip(new AbortController().signal)).outcome).toBe("unchanged"); expect(downloads).toBe(1);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("GeoIP validation and nginx failures preserve old bytes/edition; first-install failure removes the candidate", async () => {
  for (const existing of [false, true]) {
    const oldBytes = mmdbFixture(); let broken = false;
    const f = await securityFixture(() => Promise.resolve(new Response(Bun.gzipSync(broken ? Buffer.from("invalid") : new Uint8Array(mmdbFixture())))));
    f.areas.settings.patch({ security: { geoip: { enabled: true } } }, () => {});
    const path = join(f.config.dataDir, "geoip/dbip-country-lite.mmdb");
    if (existing) {
      f.files.mkdir(join(f.config.dataDir, "geoip"));
      f.files.writeFile(path, oldBytes);
      f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.geoip'", [JSON.stringify({ ...readSecuritySettings(f.db).geoip, edition: "2026-09" })]);
    }
    const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, engine: f.areas.engine, dataDir: f.config.dataDir });
    try {
      publishGeoip(f); broken = true;
      expect((await operations.geoip(new AbortController().signal)).outcome).toBe("failed");
      expect(f.files.exists(path)).toBe(existing);
      broken = false; f.reject(true);
      expect((await operations.geoip(new AbortController().signal)).outcome).toBe("rolled_back");
      expect(f.files.exists(path)).toBe(existing);
      if (existing) expect(f.files.readFile(path)).toEqual(oldBytes);
      expect(f.areas.security.geoip.status().edition).toBe(existing ? "2026-09" : null);
    } finally { await f.areas.notify.stop(); f.cleanup(); }
  }
});

test("Cloudflare applies both lists through native validation, skips matching fresh intel bodies and restores on nginx failure", async () => {
  let range = "192.0.2.0/24", requests = 0;
  const f = await securityFixture((url) => { requests++; return Promise.resolve(new Response(url.endsWith("v4") ? range : "2001:db8::/32")); });
  f.areas.settings.patch({ security: { trustedProxies: { manual: [], cloudflare: true } } }, () => {});
  const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, engine: f.areas.engine, dataDir: f.config.dataDir });
  try {
    expect((await operations.cloudflare(new AbortController().signal)).outcome).toBe("applied"); expect(requests).toBe(2);
    const path = join(f.config.dataDir, "trusted-proxies/cloudflare.json"), before = f.files.readText(path);
    const current = f.files.readlink(join(f.config.dataDir, "nginx/current"));
    expect(f.files.readText(join(f.config.dataDir, "nginx", current, "http/01-security.conf"))).toContain("set_real_ip_from 192.0.2.0/24");
    const store = f.areas.intel.store;
    store.syncSources(sources(f.now(), null).filter((source) => source.kind === "cloudflare"));
    for (const [name, body] of [["cloudflare.v4", range], ["cloudflare.v6", "2001:db8::/32"]]) {
      store.setCache(`source.${name!}`, { body });
      const row = store.source(name!)!; store.saveSource({ ...row, lastStatus: "ok", lastCheckedAt: f.now().toISOString() });
    }
    expect((await operations.cloudflare(new AbortController().signal)).outcome).toBe("unchanged"); expect(requests).toBe(2);
    f.advance(2 * 86400000); range = "198.51.100.0/24"; f.reject(true);
    expect((await operations.cloudflare(new AbortController().signal)).outcome).toBe("rolled_back");
    expect(f.files.readText(path)).toBe(before);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("cancellation or toggle-off during download cannot activate data", async () => {
  for (const mode of ["abort", "toggle"] as const) {
    const controller = new AbortController(); let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const f = await securityFixture(async (url) => { await gate; return new Response(url.endsWith("v4") ? "192.0.2.0/24" : "2001:db8::/32"); });
    f.areas.settings.patch({ security: { trustedProxies: { manual: [], cloudflare: true } } }, () => {});
    const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, engine: f.areas.engine, dataDir: f.config.dataDir });
    try {
      const result = operations.cloudflare(controller.signal);
      if (mode === "abort") controller.abort();
      else f.areas.settings.patch({ updates: { autoApply: { hubRules: true, geoip: true, cloudflare: false, ipsRules: false } } }, () => {});
      release?.(); expect((await result).outcome).toBe("failed");
      expect(f.areas.security.trustedProxies.cidrs()).toEqual([]);
    } finally { release?.(); await f.areas.notify.stop(); f.cleanup(); }
  }
});

test("native operation failures never expose remote errors; engine rollback status is treated as failure", async () => {
  const f = await securityFixture((url) => Promise.resolve(new Response(url.endsWith("v4") ? "192.0.2.0/24" : "2001:db8::/32")));
  f.areas.settings.patch({ security: { trustedProxies: { manual: [], cloudflare: true } } }, () => {});
  const applied: ApplyResult = { generationId: 1, status: "rolled_back", error: "secret=private" };
  const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, engine: { apply: () => Promise.resolve(applied) }, dataDir: f.config.dataDir });
  try {
    expect(await operations.cloudflare(new AbortController().signal)).toEqual({ outcome: "rolled_back" });
    expect(f.areas.security.trustedProxies.cidrs()).toEqual([]);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("rollback preserves an operator's newer activation while the automatic nginx apply was waiting", async () => {
  const f = await securityFixture((url) => Promise.resolve(new Response(url.endsWith("v4") ? "192.0.2.0/24" : "2001:db8::/32")));
  f.areas.settings.patch({ security: { trustedProxies: { manual: [], cloudflare: true } } }, () => {});
  const path = join(f.config.dataDir, "trusted-proxies/cloudflare.json"), operatorList = ["198.51.100.0/24"];
  const operations = createUpdateOperations({ ...f, security: f.areas.security, intel: f.areas.intel, dataDir: f.config.dataDir,
    engine: { apply() {
      f.files.writeText(path, JSON.stringify(operatorList));
      return Promise.resolve({ generationId: null, status: "failed" });
    } } });
  try {
    expect(await operations.cloudflare(new AbortController().signal)).toEqual({ outcome: "failed" });
    expect(f.areas.security.trustedProxies.cidrs()).toEqual(operatorList);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("a failing intel projection cannot turn an already-applied data update into a rollback", async () => {
  const f = await securityFixture((url) => Promise.resolve(new Response(url.endsWith("v4") ? "192.0.2.0/24" : "2001:db8::/32")));
  f.areas.settings.patch({ security: { trustedProxies: { manual: [], cloudflare: true } } }, () => {});
  const operations = createUpdateOperations({ ...f, security: f.areas.security, dataDir: f.config.dataDir,
    intel: { store: f.areas.intel.store, refresh() { throw new Error("private-storage-details"); } }, engine: f.areas.engine });
  try {
    expect((await operations.cloudflare(new AbortController().signal)).outcome).toBe("applied");
    expect(f.areas.security.trustedProxies.cidrs()).toHaveLength(2);
    expect(f.lines.join("")).not.toContain("private-storage-details");
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});
