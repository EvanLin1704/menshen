import { expect, test } from "bun:test";
import { DecisionPageSchema } from "@npc/shared";
import type { DecisionCreate } from "@npc/shared";
import { parseRawAlerts } from "../crowdsec/alerts-csv";
import { parseRawDecisions } from "../crowdsec/decisions-csv";
import type { RawDecision } from "../crowdsec/decisions-csv";
import type { AlertsRawFilters, DecisionsRawFilters } from "../crowdsec/cscli";
import { CscliOutputLimitError } from "../crowdsec/cscli";
import { createDecisions } from "./decisions";
import { securityFixture } from "./testing";
import { SecurityStatusSchema } from "./area";

const raw = await Bun.file(new URL("../crowdsec/fixtures/decisions.raw.csv", import.meta.url)).text();
const bans = await Bun.file(new URL("../crowdsec/fixtures/alerts-ban.raw.csv", import.meta.url)).text();
const captchas = await Bun.file(new URL("../crowdsec/fixtures/alerts-captcha.raw.csv", import.meta.url)).text();
const time = new Date("2026-11-11T07:00:00.000Z");

function fixture() {
  const rows = parseRawDecisions(raw), alerts = [...parseRawAlerts(bans), ...parseRawAlerts(captchas)];
  const queries: DecisionsRawFilters[] = [], joins: AlertsRawFilters[] = [], deleted: (number | string)[] = [], added: DecisionCreate[] = [];
  const cscli = {
    decisionsRaw(filters: DecisionsRawFilters = {}) { queries.push(filters); return Promise.resolve(rows); },
    alertsRaw(filters: AlertsRawFilters) { joins.push(filters); return Promise.resolve(alerts); },
    decisionsDelete(id: number) { deleted.push(id); return Promise.resolve(); },
    decisionsDeleteByValue(value: string) { deleted.push(value); return Promise.resolve(); },
    decisionsAdd(input: DecisionCreate) {
      added.push(input);
      rows.push({ ...rows[0]!, id: 5000, alertId: 5001, value: input.value, type: input.type, origin: "cscli", expiration: "2m",
        reason: input.reason || "manual 'ban' from 'npc'" });
      alerts.push({ id: 5001, scope: "Ip", value: input.value, reason: input.reason, createdAt: "2026-11-11T06:59:59Z", kind: "cscli" });
      return Promise.resolve();
    },
  };
  return { rows, alerts, queries, joins, deleted, added, cscli, service: createDecisions(cscli, () => time) };
}

test("decisions join both alert types by alert_id, fall back to now and preserve ordering and sanitization", async () => {
  const f = fixture();
  f.rows.push({ ...f.rows[0]!, reason: "line\n\u202e" + "x".repeat(210) });
  const rows = await f.service.all();
  expect(f.queries).toEqual([{}]); expect(f.joins).toEqual([{ type: "ban" }, { type: "captcha" }]);
  expect(rows.map((row) => row.id)).toEqual([2403, 2402, 2401, 2400, 2399, 2, 1]);
  expect(rows[0]).toMatchObject({ createdAt: "2026-11-11T06:14:01.000Z", expiresAt: "2026-11-11T07:59:57.000Z",
    value: "2001:db8::7", reason: "line" + "x".repeat(196) });
  expect(rows[1]?.reason).toBe('quoted "x" range');
  expect(rows[2]).toMatchObject({ createdAt: "2026-11-11T06:14:00.000Z", type: "captcha", reason: "manual, with comma" });
  expect(rows.at(-1)?.createdAt).toBe(time.toISOString());
});

test("all decision reads start in parallel", async () => {
  const f = fixture();
  const started: string[] = [];
  let finish!: (rows: RawDecision[]) => void;
  const service = createDecisions({ ...f.cscli,
    decisionsRaw() { started.push("decisions"); return new Promise<RawDecision[]>((resolve) => { finish = resolve; }); },
    alertsRaw({ type }) { started.push(type); return Promise.resolve(f.alerts); },
  }, () => time);
  const pending = service.all();
  expect(started).toEqual(["decisions", "ban", "captcha"]);
  finish(f.rows); expect(await pending).toHaveLength(7);
});

test("simulated, expired, unsupported types and scopes are dropped; IP/range scopes ignore case", async () => {
  const f = fixture(), base = f.rows[0]!;
  f.rows.splice(0, f.rows.length,
    { ...base, id: 1, simulated: true }, { ...base, id: 2, expiration: "-1s" }, { ...base, id: 3, expiration: "0s" },
    { ...base, id: 4, scope: "As", value: "1234" }, { ...base, id: 5, type: "allow" },
    { ...base, id: 6, scope: "iP" }, { ...base, id: 7, scope: "rAnGe", value: "198.51.100.0/24" });
  expect((await f.service.all()).map((row) => row.id)).toEqual([7, 6]);
});

test("list pushes every filter down, applies them locally, then pages with exact totals", async () => {
  const f = fixture();
  const filters = { value: "2001:db8::7", type: "ban" as const, origin: "cscli" };
  const result = await f.service.list({ ...filters, page: 1, perPage: 1 });
  expect(result).toMatchObject({ total: 1, page: 1, perPage: 1 }); expect(result.items[0]?.id).toBe(2403);
  expect(f.queries).toEqual([filters]);
  for (const filter of [{ value: "198.51.100.0/24" }, { type: "captcha" as const }, { origin: "crowdsec" }]) {
    const result = await f.service.list({ ...filter, page: 1, perPage: 10 });
    expect(result.items.every((row) => Object.entries(filter).every(([key, value]) => Reflect.get(row, key) === value))).toBe(true);
    expect(f.queries.at(-1)).toMatchObject(filter);
  }
  expect(await f.service.list({ page: 3, perPage: 2 })).toMatchObject({ total: 7, items: [{ id: 2399 }, { id: 2 }] });
  expect(await f.service.list({ page: 5, perPage: 2 })).toMatchObject({ total: 7, items: [] });
});

test("remove and unban use only active raw decisions for 404 versus success", async () => {
  const f = fixture();
  f.rows.push({ ...f.rows[0]!, id: 5000, simulated: true, value: "203.0.113.99" });
  for (const id of [9999, 5000]) expect(await f.service.remove(id).catch((error: unknown) => error)).toMatchObject({ status: 404 });
  expect(await f.service.unban({ value: "203.0.113.99" }).catch((error: unknown) => error)).toMatchObject({ status: 404 });
  await f.service.remove(2403);
  for (const value of ["2001:db8::7", "198.51.100.0/24"]) await f.service.unban({ value });
  expect(f.deleted).toEqual([2403, "2001:db8::7", "198.51.100.0/24"]);
  expect(f.joins).toEqual([]); expect(f.queries).toHaveLength(6); expect(f.queries.every((query) => Object.keys(query).length === 0)).toBe(true);
});

test("create diffs raw reads for the value and joins the new id, including cscli's default reason", async () => {
  for (const reason of ["manual, quoted", ""]) {
    const f = fixture();
    const input = { value: "203.0.113.5", type: "captcha" as const, duration: "2m", reason };
    const item = await f.service.create(input);
    expect(item).toMatchObject({ id: 5000, value: input.value, type: "captcha", reason: reason || "manual 'ban' from 'npc'",
      createdAt: "2026-11-11T06:59:59.000Z", expiresAt: "2026-11-11T07:02:00.000Z" });
    expect(f.queries).toEqual([{ value: input.value }, { value: input.value }]);
    expect(f.joins).toEqual([{ type: "captcha" }]); expect(f.added).toEqual([input]);
  }
  const f = fixture();
  const service = createDecisions({ ...f.cscli, decisionsAdd: () => Promise.resolve() }, () => time);
  expect(await service.create({ value: "2001:db8::7", type: "ban", duration: "2m", reason: "" }).catch(String)).toContain("did not return the created decision");
});

test("20,000 raw decisions parse, page through the API, and count in status without an alert join", async () => {
  const f = await securityFixture();
  try {
    const header = raw.split("\n")[0]!;
    const csv = header + "\n" + Array.from({ length: 20000 }, (_, i) => `${i + 1},crowdsec,Ip:45.1.${Math.floor(i / 256)}.${i % 256},crowdsecurity/appsec-native,ban,,,4,3h57m32s,false,${i + 1}\n`).join("");
    expect(Buffer.byteLength(csv)).toBeGreaterThan(1_500_000); expect(Buffer.byteLength(csv)).toBeLessThan(2_000_000);
    expect(parseRawDecisions(csv)).toHaveLength(20000);
    f.setDecisionsCsv(csv);
    const admin = await f.admin();
    const response = await admin.request("/security/decisions?page=200&perPage=100"); expect(response.status).toBe(200);
    const result = DecisionPageSchema.parse(await response.json());
    expect(result.total).toBe(20000); expect(result.items).toHaveLength(100);
    expect(result.items[0]?.id).toBe(100); expect(result.items.at(-1)?.id).toBe(1);
    const before = f.commands.length;
    const status = await admin.request("/security/status"); expect(status.status).toBe(200);
    expect(SecurityStatusSchema.parse(await status.json()).activeDecisions).toBe(20000);
    expect(f.commands.slice(before).filter((args) => args[0] === "alerts")).toEqual([["alerts", "list", "--limit=0", "--since=86400s"]]);
    f.setDecisionsCsv(csv + "20001,crowdsec,Ip:45.2.0.1,simulated,ban,,,1,1h,true,20001\n" +
      "20002,crowdsec,Ip:45.2.0.2,expired,ban,,,1,-1s,false,20002\n" +
      "20003,crowdsec,As:1234,other scope,ban,,,1,1h,false,20003\n" +
      "20004,crowdsec,Ip:45.2.0.4,other action,allow,,,1,1h,false,20004\n" + csv.split("\n")[1]! + "\n");
    expect(SecurityStatusSchema.parse(await (await admin.request("/security/status")).json()).activeDecisions).toBe(20000);
  } finally { f.cleanup(); }
});

test("decision output caps surface as an error and the existing API 500 envelope, never a partial page/count", async () => {
  const f = fixture();
  const service = createDecisions({ ...f.cscli, decisionsRaw: () => Promise.reject(new CscliOutputLimitError()) }, () => time);
  expect(await service.list({ page: 1, perPage: 10 }).catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
  const app = await securityFixture();
  try {
    app.setDecisionsCsv(raw, true);
    const admin = await app.admin();
    for (const path of ["/security/decisions", "/security/status"]) {
      const response = await admin.request(path); expect(response.status).toBe(500);
      expect(await response.json()).toMatchObject({ error: { code: "internal" } });
    }
  } finally { app.cleanup(); }
});
