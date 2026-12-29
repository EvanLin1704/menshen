import { expect, test } from "bun:test";
import { IpsRulesUpdateSchema, IpsStatusSchema, UpdatesSettingsPatchSchema, eventText, auditText, languages } from "./index";
import { choose } from "./i18n/language";

const documents = await Bun.file(new URL("../../ai/README.md", import.meta.url)).exists();
const status = { installed: true, enabled: true, container: true, running: true, version: "8.0.8 RELEASE", uptimeSeconds: 42,
  rules: { loaded: 51628, failed: 0, updatedAt: "2026-11-11T08:27:45.032Z" }, capture: { packets: 200, drops: 3 }, alertsLast24h: 2 };
test("IPS schemas bound every field and preserve unavailable counters", () => {
  expect(IpsStatusSchema.parse(status)).toEqual(status);
  const down = { ...status, running: false, version: null, uptimeSeconds: null,
    rules: { loaded: null, failed: null, updatedAt: null }, capture: { packets: null, drops: null } };
  expect(IpsStatusSchema.parse(down)).toEqual(down);
  for (const patch of [{ version: "a\n" }, { version: "x".repeat(101) }, { uptimeSeconds: -1 }, { alertsLast24h: 1.5 },
    { capture: { packets: Number.MAX_SAFE_INTEGER + 1, drops: 0 } }, { rules: { ...status.rules, failed: -1 } },
    { rules: { ...status.rules, updatedAt: "yesterday" } }, { extra: true }]) expect(IpsStatusSchema.safeParse({ ...status, ...patch }).success).toBe(false);
  for (const outcome of ["applied", "unchanged", "rolled_back", "failed"]) expect(IpsRulesUpdateSchema.safeParse({ outcome, running: false, count: 0, updatedAt: null }).success).toBe(true);
  const failed = { outcome: "failed" as const, running: false, count: 0, updatedAt: null, error: "IPS archive digest mismatch" };
  expect(IpsRulesUpdateSchema.parse(failed)).toEqual(failed);
  for (const error of ["", "x".repeat(201), "unsafe\n", "unsafe\0"]) expect(IpsRulesUpdateSchema.safeParse({ ...failed, error }).success).toBe(false);
  expect(UpdatesSettingsPatchSchema.parse({ autoApply: { hubRules: true, geoip: false, cloudflare: true } }).autoApply?.ipsRules).toBe(true);
});

test("IPS notifications and audits describe counts, offline state and rollback in every language", () => {
  for (const language of languages) {
    const applied = eventText("data_update_applied", { item: "ips", outcome: "applied", count: 51628, running: false }, language);
    expect(applied.title).toContain("IPS"); expect(applied.body).toContain("51628");
    expect(applied.body).toContain(choose(["IPS 尚未執行", "IPS not running", "IPS は稼働していません"], language));
    expect(eventText("data_update_rolled_back", { item: "ips", outcome: "rolled_back" }, language).body).toContain(choose(["已回復先前資料", "previous data restored", "以前のデータに戻しました"], language));
    expect([true, false].map((enabled) => auditText("security.ips.update", { enabled }, language).split(": ")[1])).toEqual([choose(["開啟", "on", "オン"], language), choose(["關閉", "off", "オフ"], language)]);
    for (const action of ["security.ips.rules.update", "security.ips.update", "updates.auto_apply.ips"]) expect(auditText(action, {}, language)).toContain("IPS");
  }
});

test.skipIf(!documents)("IPS API documentation examples validate against their public response schemas", async () => {
  const doc = await Bun.file(new URL("../../ai/api/IPS.md", import.meta.url)).text();
  const blocks = [...doc.matchAll(/```json\n([\s\S]*?)\n```/g)].map((match) => JSON.parse(match[1]!) as unknown);
  expect(blocks).toHaveLength(2);
  expect(IpsStatusSchema.parse(blocks[0])).toEqual(status);
  expect(IpsRulesUpdateSchema.parse(blocks[1])).toMatchObject({ outcome: "applied", running: false, count: 51628 });
});
