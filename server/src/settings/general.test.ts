import { expect, test } from "bun:test";
import { SettingsSchema, SettingsPatchSchema, SettingsMutationResponseSchema, AuditPageSchema } from "@npc/shared";
import { notifyFixture } from "../notify/testing";
import { wiredFixture } from "../hosts/testing";
import { migrateCore } from "../main";
import generalSql from "../../migrations/0014_general_settings.sql" with { type: "text" };

test("0014 upgrades existing settings atomically, defaults to zh-TW and is idempotent", () => {
  const f = notifyFixture();
  try {
    f.db.execute("DELETE FROM settings WHERE key = 'general.language'");
    f.db.execute("DELETE FROM schema_migrations WHERE name = '0014_general_settings.sql'");
    const existing = f.db.query("SELECT * FROM settings ORDER BY key");
    expect(() => f.db.migrate([{ name: "0014_general_settings.sql", sql: generalSql + "\nSELECT * FROM missing_table;" }])).toThrow();
    expect(f.db.query("SELECT * FROM settings ORDER BY key")).toEqual(existing);
    expect(f.db.query("SELECT * FROM schema_migrations WHERE name = '0014_general_settings.sql'")).toEqual([]);
    migrateCore(f.db);
    expect(f.db.query("SELECT * FROM settings WHERE key != 'general.language' ORDER BY key")).toEqual(existing);
    expect(f.settings.read().general).toEqual({ language: "zh-TW" });
    f.settings.patch({ general: { language: "en" } }, () => {}); migrateCore(f.db);
    expect(f.settings.read().general.language).toBe("en");
    expect(f.db.query("PRAGMA integrity_check")).toEqual([{ integrity_check: "ok" }]);
  } finally { f.cleanup(); }
});

test("general language validates, persists, notifies subscribers and rolls back on audit failure without a config apply", () => {
  const f = notifyFixture(); const calls: string[][] = [];
  try {
    const before = f.settings.read(); expect(SettingsSchema.parse(before).general.language).toBe("zh-TW");
    f.settings.onChange((sections) => { calls.push(sections); });
    expect(f.settings.preview({ general: { language: "en" } }).item.general.language).toBe("en");
    expect(f.settings.read()).toEqual(before); expect(calls).toEqual([]);
    expect(() => f.settings.patch({ general: { language: "en" } }, () => { throw new Error("audit failed"); })).toThrow();
    expect(f.settings.read()).toEqual(before);
    const result = f.settings.patch({ general: { language: "en" } }, (old, next) => {
      expect(old.general.language).toBe("zh-TW"); expect(next.general.language).toBe("en");
    });
    expect(result.nginxChanged).toBe(false); expect(f.settings.read().general.language).toBe("en"); expect(calls).toEqual([["general"]]);
    for (const general of [{}, { language: "zh-CN" }, { language: null }, { language: "en", extra: true }]) expect(SettingsPatchSchema.safeParse({ general }).success).toBe(false);
    expect(SettingsPatchSchema.parse({ general: { language: "zh-TW" } })).toEqual({ general: { language: "zh-TW" } });
  } finally { f.cleanup(); }
});

test("general settings API requires admin, records the existing settings action in English and does not reload nginx", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    expect(SettingsSchema.parse(await (await admin.request("/settings")).json()).general.language).toBe("zh-TW");
    const response = await admin.request("/settings", "PATCH", { general: { language: "en" } });
    expect(response.status).toBe(200);
    const result = SettingsMutationResponseSchema.parse(await response.json());
    expect(result.item.general.language).toBe("en"); expect(result.apply.status).toBe("unchanged");
    const entries = AuditPageSchema.parse(await (await admin.request("/audit?action=settings.update")).json()).items;
    expect(entries[0]).toMatchObject({ action: "settings.update", summary: "Settings updated", diff: { before: { general: { language: "zh-TW" } }, after: { general: { language: "en" } } } });
    expect((await admin.request("/users", "POST", { email: "viewer@example.test", name: "Viewer", password: "viewer-password-123", role: "viewer" })).status).toBe(201);
    const viewer = await f.identity("viewer@example.test", "viewer-password-123");
    expect((await viewer.request("/settings", "PATCH", { general: { language: "zh-TW" } })).status).toBe(403);
  } finally { f.cleanup(); }
});
