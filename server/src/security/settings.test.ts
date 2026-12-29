import { expect, test } from "bun:test";
import { join } from "node:path";
import { SettingsMutationResponseSchema } from "@npc/shared";
import { securityFixture } from "./testing";

test("settings follow-ups apply nginx and AppSec, keep secrets private, and avoid runtime work for metadata/no-op", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const security of [{ paranoiaLevel: 2 }, { appsecBodyLimitBytes: 2048 }, { appsecFailureAction: "deny" },
      { captcha: { provider: "turnstile", siteKey: "public-site" }, captchaSecretKey: "private-captcha-secret" },
      { privacyLogging: true }, { trustedProxies: { manual: ["192.0.2.0/24"], cloudflare: false } }, { proxyProtocolIn: true }]) {
      const before = f.appsecCalls();
      const response = await admin.request("/settings", "PATCH", { security }); expect(response.status).toBe(200);
      const result = SettingsMutationResponseSchema.parse(await response.json());
      expect(["applied", "unchanged"]).toContain(result.apply.status); expect(f.appsecCalls()).toBe(before + 1);
      expect(JSON.stringify(result)).not.toContain("private-captcha-secret");
    }
    const current = f.files.readlink(join(f.config.dataDir, "nginx/current"));
    const bouncer = f.files.readText(join(f.config.dataDir, "nginx", current, "crowdsec/bouncer.conf"));
    expect(bouncer).toContain("SECRET_KEY=private-captcha-secret"); expect(bouncer).toContain("APPSEC_FAILURE_ACTION=deny");
    const before = f.appsecCalls();
    for (const security of [{ passkeyLogin: false }, { consoleEnrolKey: "private-console-secret" }, { paranoiaLevel: 2 }, { captchaSecretKey: "private-captcha-secret" }]) {
      const result = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { security })).json()); expect(result.apply.status).toBe("unchanged");
    }
    expect(f.appsecCalls()).toBe(before);
    const evidence = JSON.stringify(f.db.query("SELECT diff FROM audit_log")) + f.lines.join("\n");
    expect(evidence).not.toContain("private-captcha-secret"); expect(evidence).not.toContain("private-console-secret");
    const stored = JSON.stringify(f.db.query("SELECT value FROM settings WHERE key LIKE '%_enc'")); expect(stored).not.toContain("private-captcha-secret");
  } finally { f.cleanup(); }
});

test("community opt-in registers before commit, opt-out removes local credentials, failures restore setting and credentials", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(); const path = join(f.config.crowdsecDir, "online_api_credentials.yaml");
    f.rejectCapi(true);
    let result = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { security: { communityBlocklist: true } })).json());
    expect(result.apply.status).toBe("failed"); expect(result.item.security.communityBlocklist).toBe(false); expect(f.files.exists(path)).toBe(false);
    f.rejectCapi(false);
    result = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { security: { communityBlocklist: true } })).json());
    expect(result.item.security.communityBlocklist).toBe(true); expect(f.files.exists(path)).toBe(true);
    expect(f.commands.find((args) => args[0] === "capi" && args[1] === "register")).toEqual(["capi", "register", "--file", path]);
    f.reject(true);
    result = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { security: { communityBlocklist: false, privacyLogging: true } })).json());
    expect(["failed", "rolled_back"]).toContain(result.apply.status); expect(result.item.security.communityBlocklist).toBe(true); expect(f.files.exists(path)).toBe(true);
    expect(result.item.security.privacyLogging).toBe(true);
    f.reject(false);
    result = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { security: { communityBlocklist: false } })).json());
    expect(result.item.security.communityBlocklist).toBe(false); expect(f.files.exists(path)).toBe(false);
    expect(JSON.stringify(f.db.query("SELECT diff FROM audit_log"))).not.toContain("private-capi-credentials");
  } finally { f.cleanup(); }
});
