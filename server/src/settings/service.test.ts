import { expect, test } from "bun:test";
import { AuditPageSchema, SettingsSchema, SettingsMutationResponseSchema, z } from "@npc/shared";
import { wiredFixture } from "../hosts/testing";
import { createSettingsStore } from "./service";
import { createSecretBox, loadOrCreateMasterKey } from "../adapters/secrets";
import { createHostModelRepository } from "../nginx/model";
import { securitySettings } from "../nginx/fixtures";
import { securityFixture } from "../security/testing";
import { updatesFixture } from "../updates/testing";

const secretRow = (value: unknown) => z.object({ value: z.string().transform((text) => JSON.parse(text) as unknown).pipe(z.string().nullable()) }).parse(value).value;

test("settings subscribers receive patched sections synchronously after commit, and unsubscribe", () => {
  const f = updatesFixture(), calls: string[][] = [], second: string[][] = [];
  try {
    const unsubscribe = f.settings.onChange((sections) => {
      f.db.execute("BEGIN");
      try { expect(f.settings.read().updates.hubHour).toBe(7); } finally { f.db.execute("ROLLBACK"); }
      calls.push([...sections]); sections.length = 0;
    });
    f.settings.onChange((sections) => { second.push(sections); });
    const result = f.settings.patch({ updates: { hubHour: 7 }, notifications: { wafDigest: false } }, () => { expect(calls).toEqual([]); });
    expect(result.item.updates.hubHour).toBe(7);
    expect(calls).toEqual([["updates", "notifications"]]); expect(second).toEqual(calls);
    unsubscribe(); unsubscribe();
    f.settings.patch({ security: { paranoiaLevel: 2 }, acme: { email: "operator@example.test" }, nginx: { publicHttpsPort: 8443 } }, () => {});
    expect(calls).toHaveLength(1); expect(second[1]).toEqual(["nginx", "acme", "security"]);
  } finally { f.cleanup(); }
});

test("settings subscribers ignore previews and failed patches; a throwing subscriber cannot fail a committed patch", () => {
  const f = updatesFixture(), calls: string[][] = [];
  try {
    f.settings.onChange((sections) => { calls.push(sections); });
    const before = f.settings.read();
    expect(f.settings.preview({ updates: { hubHour: 8 } }).item.updates.hubHour).toBe(8);
    expect(f.settings.read()).toEqual(before); expect(calls).toEqual([]);
    expect(() => f.settings.preview({ updates: { hubHour: 24 } })).toThrow();
    expect(() => f.settings.patch({ updates: { hubHour: 24 } }, () => {})).toThrow();
    expect(() => f.settings.patch({ updates: { hubHour: 8 } }, () => { throw new Error("audit failed"); })).toThrow("audit failed");
    expect(f.settings.read()).toEqual(before); expect(calls).toEqual([]);
    f.settings.onChange(() => { throw new Error("subscriber failed"); });
    const after: string[][] = []; f.settings.onChange((sections) => { after.push(sections); });
    expect(f.settings.patch({ updates: { hubHour: 8 } }, () => {}).item.updates.hubHour).toBe(8);
    expect(f.settings.read().updates.hubHour).toBe(8); expect(calls).toEqual([["updates"]]); expect(after).toEqual(calls);
  } finally { f.cleanup(); }
});

test("security settings read migration defaults, preserve server metadata, replace nested input and reach the engine model", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    expect(SettingsSchema.parse(await (await admin.request("/settings")).json()).security).toEqual(securitySettings);
    const updatedAt = "2026-10-29T12:00:00Z";
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.trusted_proxies'", [JSON.stringify({ manual: ["127.0.0.1"], cloudflare: true, cloudflareUpdatedAt: updatedAt })]);
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.geoip'", [JSON.stringify({ enabled: false, source: "dbip-lite", edition: "2026-10", updatedAt })]);
    const patch = { security: { trustedProxies: { manual: ["192.0.2.0/24"], cloudflare: false }, geoip: { enabled: true },
      paranoiaLevel: 3, appsecFailureAction: "deny", appsecBodyLimitBytes: 1024, communityBlocklist: true,
      proxyProtocolIn: true, privacyLogging: true, passkeyLogin: false, captcha: { provider: "turnstile", siteKey: "public-site-key" } } };
    const response = await admin.request("/settings", "PATCH", patch);
    expect(response.status).toBe(200);
    const item = SettingsMutationResponseSchema.parse(await response.json()).item;
    expect(item.security).toMatchObject(patch.security);
    expect(item.security.trustedProxies).toEqual({ ...patch.security.trustedProxies, cloudflareUpdatedAt: updatedAt });
    expect(item.security.geoip).toEqual({ enabled: true, source: "dbip-lite", edition: "2026-10", updatedAt });
    expect(createHostModelRepository(f.db).load()).toMatchObject({ settings: { security: item.security }, crowdsec: { enabled: false, apiKey: null } });
    expect((await admin.request("/settings", "PATCH", { security: { trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null } } })).status).toBe(400);
    expect((await admin.request("/settings", "PATCH", { security: { geoip: { enabled: true, edition: "forged" } } })).status).toBe(400);
    expect((await admin.request("/settings", "PATCH", { security: { hub: { snapshot: "forged" } } })).status).toBe(400);
    expect(f.areas.settings.patch({ security: { paranoiaLevel: 4 } }, () => {}).nginxChanged).toBe(true);
    expect(f.areas.settings.patch({ security: { paranoiaLevel: 4 } }, () => {}).nginxChanged).toBe(false);
  } finally { f.cleanup(); }
});

test("security secrets seal at rest, preserve on omission, clear on null and never reach responses, audits or logs", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    const first = { captchaSecretKey: "captcha-private-fixture", consoleEnrolKey: "console-private-fixture" };
    const response = await admin.request("/settings", "PATCH", { security: first });
    expect(response.status).toBe(200);
    const item = SettingsMutationResponseSchema.parse(await response.json()).item;
    const box = createSecretBox(loadOrCreateMasterKey(f.config.dataDir, f.files));
    const stored = () => f.db.query("SELECT key, value FROM settings WHERE key IN ('security.captcha_secret_enc','security.console_enrol_key_enc') ORDER BY key");
    const rows = stored();
    for (const row of rows) {
      const key = z.string().parse(row.key);
      const sealed = z.string().parse(secretRow(row));
      expect(sealed).toStartWith("v1.");
      expect(box.open(sealed, key)).toBe(key === "security.captcha_secret_enc" ? first.captchaSecretKey : first.consoleEnrolKey);
      expect(() => box.open(sealed, "wrong-context")).toThrow();
    }
    expect(f.areas.settings.patch({ security: first }, () => {}).nginxChanged).toBe(false);
    expect(f.areas.settings.patch({ security: { captcha: null } }, () => {}).nginxChanged).toBe(false);
    expect(stored()).toEqual(rows);
    const changed = f.areas.settings.patch({ security: { captchaSecretKey: "replacement-private-fixture" } }, () => {});
    expect(changed.nginxChanged).toBe(true);
    expect(stored()[1]).toEqual(rows[1]);
    const audit = AuditPageSchema.parse(await (await admin.request("/audit?perPage=200")).json());
    expect(audit.items.some((entry) => entry.action === "security.settings.update")).toBe(true);
    const visible = JSON.stringify({ item, audit, logs: f.lines });
    for (const value of [...Object.values(first), "replacement-private-fixture", "captchaSecretKey", "consoleEnrolKey", "v1."]) expect(visible).not.toContain(value);
    const cleared = f.areas.settings.patch({ security: { captchaSecretKey: null, consoleEnrolKey: null } }, () => {});
    expect(cleared.nginxChanged).toBe(true);
    expect(stored().map(secretRow)).toEqual([null, null]);
  } finally { f.cleanup(); }
});

test("security settings and sealed secrets roll back together on audit failure; corrupt storage is rejected", async () => {
  const f = await wiredFixture();
  try {
    const store = createSettingsStore(f.db, f.files, f.config.dataDir, () => new Date(), createSecretBox(Buffer.alloc(32, 7)));
    const before = store.read();
    expect(() => store.patch({ security: { paranoiaLevel: 4, captchaSecretKey: "rollback-private-fixture" } }, () => { throw new Error("Audit unavailable"); })).toThrow("Audit unavailable");
    expect(store.read()).toEqual(before);
    expect(secretRow(f.db.query("SELECT value FROM settings WHERE key = 'security.captcha_secret_enc'")[0])).toBeNull();
    f.db.execute("UPDATE settings SET value = '5' WHERE key = 'security.paranoia_level'");
    expect(() => store.read()).toThrow();
  } finally { f.cleanup(); }
});
