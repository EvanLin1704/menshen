import { expect, test } from "bun:test";
import { UpdatesSettingsPatchSchema } from "@npc/shared";
import ipsSql from "../../migrations/0016_ips.sql" with { type: "text" };
import { readUpdatesSettings } from "./service";
import { updatesFixture } from "../updates/testing";

test("0016 adds the default-on IPS setting without changing existing toggles and reruns idempotently", () => {
  const f = updatesFixture();
  try {
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'updates.auto_apply'", [JSON.stringify({ hubRules: false, geoip: true, cloudflare: false })]);
    f.db.execute("DELETE FROM schema_migrations WHERE name = '0016_ips.sql'");
    f.db.migrate([{ name: "0016_ips.sql", sql: ipsSql }]);
    expect(readUpdatesSettings(f.db).autoApply).toEqual({ hubRules: false, geoip: true, cloudflare: false, ipsRules: true });
    f.settings.patch({ updates: { autoApply: { hubRules: false, geoip: true, cloudflare: false, ipsRules: false } } }, () => {});
    f.db.execute(ipsSql);
    expect(readUpdatesSettings(f.db).autoApply.ipsRules).toBe(false);
    f.db.migrate([{ name: "0016_ips.sql", sql: ipsSql }]);
    expect(readUpdatesSettings(f.db).autoApply.ipsRules).toBe(false);
    expect(UpdatesSettingsPatchSchema.parse({ autoApply: { hubRules: true, geoip: false, cloudflare: false } }).autoApply?.ipsRules).toBe(true);
    expect(UpdatesSettingsPatchSchema.safeParse({ autoApply: { hubRules: true, geoip: false, cloudflare: false, ipsRules: "true" } }).success).toBe(false);
  } finally { f.cleanup(); }
});
