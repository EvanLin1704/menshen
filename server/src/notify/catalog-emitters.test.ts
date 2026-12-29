import { expect, test } from "bun:test";
import type { Event } from "@npc/shared";
import { renderEvent } from "./render";
import { intelFixture } from "../intel/testing";
import { createScheduler } from "../intel/scheduler";
import { createRequester } from "../intel/request";
import { urls } from "../intel/sources";
import { readUpdatesSettings } from "../settings/service";
import { updatesFixture } from "../updates/testing";
import { createUpdatesScheduler } from "../updates/scheduler";

const rules = Array.from({ length: 70 }, (_, i) => `crowdsecurity/vpatch-CVE-2026-${10000 + i}-`.padEnd(200, "x"));
function localized(event: Event) {
  expect(JSON.stringify(event.data).length).toBeLessThanOrEqual(16384);
  expect(event.data.truncated).toBeUndefined();
  expect(renderEvent(event).text).toContain("已更新 70 項規則；CVE 修補規則：70 項。");
  expect(renderEvent(event, { language: "en" }).text).toContain("70 rules updated; 70 CVE patch rules.");
}

test("intel hub events retain bounded catalog data and complete counts for large rule updates", async () => {
  const f = intelFixture(); let added = false;
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped: () => [], packages: () => [],
    sources: () => [{ name: "crowdsec.hub", component: "crowdsec-hub", kind: "crowdsec_hub", url: urls.hub }],
    request: createRequester(() => Promise.resolve(Response.json({ "appsec-rules": { "crowdsecurity/base": { version: "1" },
      ...Object.fromEntries(added ? rules.map((rule) => [rule, { version: "1" }]) : []) } }))) });
  try {
    await scheduler.check(); added = true; await scheduler.check();
    const event = f.events.list({ page: 1, perPage: 50, type: "hub_rules_updated" }).items[0]!;
    expect(event.title).toBe("CrowdSec hub rules updated"); localized(event);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("automatic hub updates retain bounded catalog data and complete counts for large rule updates", async () => {
  const f = updatesFixture();
  const scheduler = createUpdatesScheduler({ ...f, operations: { ips: () => Promise.resolve({ outcome: "unchanged" }),
    hub: () => Promise.resolve({ outcome: "applied", changed: rules, cveRules: rules }),
    geoip: () => Promise.resolve({ outcome: "unchanged" }), cloudflare: () => Promise.resolve({ outcome: "unchanged" }),
  } });
  f.settings.patch({ updates: { hubHour: (f.now().getHours() + 1) % 24 } }, () => {});
  try {
    scheduler.start(); await f.advance(3600000);
    const event = f.events.list({ page: 1, perPage: 50, type: "hub_rules_updated" }).items[0]!;
    expect(event.title).toBe("CrowdSec hub rules updated"); localized(event);
  } finally { await scheduler.stop(); f.cleanup(); }
});
