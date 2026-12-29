import { join } from "node:path";
import { LogsSettingsSchema, LOGS_DEFAULTS, SettingsSchema, SettingsPatchSchema, SecuritySettingsSchema, UpdatesSettingsSchema, NotificationsSettingsSchema, CertificateSchema, z } from "@npc/shared";
import type { Settings, SecuritySettings, UpdatesSettings } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import { createSecretBox, loadOrCreateMasterKey } from "../adapters/secrets";
import type { SecretBox } from "../adapters/secrets";
import { ApiError } from "../hosts/http";

const keys = {
  mcp: { enabled: "mcp.enabled" },
  logs: { enabled: "logs.enabled", retentionDays: "logs.retention_days", maxTotalMiB: "logs.max_total_mib" },
  general: { language: "general.language" },
  nginx: { defaultSite: "nginx.default_site", publicHttpsPort: "nginx.public_https_port" },
  acme: { email: "acme.email", directoryUrl: "acme.directory_url", caBundlePath: "acme.ca_bundle_path",
    profile: "acme.profile", keyType: "acme.key_type", tosAcceptedAt: "acme.tos_accepted_at" },
  security: { paranoiaLevel: "security.paranoia_level", appsecFailureAction: "security.appsec_failure_action",
    appsecBodyLimitBytes: "security.appsec_body_limit_bytes", captcha: "security.captcha", communityBlocklist: "security.community_blocklist",
    proxyProtocolIn: "security.proxy_protocol_in", trustedProxies: "security.trusted_proxies", privacyLogging: "security.privacy_logging",
    adminHost: "security.admin_host", geoip: "security.geoip", hub: "security.hub", passkeyLogin: "security.passkey_login" },
  updates: { checkEveryHours: "updates.check_every_hours", manifestUrl: "updates.manifest_url", autoApply: "updates.auto_apply", hubHour: "updates.hub_hour" },
  notifications: { defaultThreshold: "notifications.default_threshold", wafDigest: "notifications.waf_digest", loginAnomalies: "notifications.login_anomalies" },
} as const;
export const updatesSecretKeys = { githubToken: "updates.github_token_enc", nvdApiKey: "updates.nvd_api_key_enc" } as const;
const Row = z.strictObject({ key: z.string(), value: z.string() });
export const AcmeSettingsSchema = SettingsSchema.shape.acme;

function sectionKeys(section: keyof typeof keys): Record<string, string> {
  switch (section) {
    case "logs": return keys.logs;
    case "mcp": return keys.mcp;
    case "general": return keys.general;
    case "nginx": return keys.nginx;
    case "acme": return keys.acme;
    case "security": return keys.security;
    case "updates": return keys.updates;
    case "notifications": return keys.notifications;
  }
}
function readSection(db: DatabaseConnection, section: keyof typeof keys): unknown {
  const rows = z.array(Row).parse(db.query("SELECT key, value FROM settings WHERE key LIKE ?", [`${section}.%`]));
  return Object.fromEntries(Object.entries(sectionKeys(section)).map(([field, key]) => {
    const row = rows.find((row) => row.key === key);
    return [field, row ? JSON.parse(row.value) as unknown : undefined];
  }));
}
export function readSecuritySettings(db: DatabaseConnection): SecuritySettings {
  return SecuritySettingsSchema.parse(readSection(db, "security"));
}
function storedSecret(db: DatabaseConnection, key: string): string | null {
  const row = Row.parse(db.query("SELECT key, value FROM settings WHERE key = ?", [key])[0]);
  return z.string().nullable().parse(JSON.parse(row.value) as unknown);
}
export function readUpdatesSettings(db: DatabaseConnection): UpdatesSettings {
  return UpdatesSettingsSchema.parse({ ...readSection(db, "updates") as object,
    githubToken: storedSecret(db, updatesSecretKeys.githubToken) !== null, nvdApiKey: storedSecret(db, updatesSecretKeys.nvdApiKey) !== null });
}

export function readLogsSettings(db: DatabaseConnection) {
  const stored = readSection(db, "logs") as Record<string, unknown>;
  return LogsSettingsSchema.parse({ ...LOGS_DEFAULTS, ...Object.fromEntries(Object.entries(stored).filter(([, value]) => value !== undefined)) });
}

export function caBundlePath(path: string, dataDir: string, files: FileSystem): string {
  AcmeSettingsSchema.shape.caBundlePath.unwrap().parse(path);
  try {
    const canonical = files.resolve(join(dataDir, path.slice("/data/".length)));
    if (!files.exists(canonical, "file")) throw new Error("Missing CA bundle");
    return canonical;
  } catch { throw new ApiError(400, "validation", "CA bundle must be an existing regular file confined under /data"); }
}

export function createSettingsStore(db: DatabaseConnection, files: FileSystem, dataDir: string, now: () => Date, secrets?: SecretBox) {
  const listeners = new Set<(sections: string[]) => void>();
  const readAcme = () => AcmeSettingsSchema.parse(readSection(db, "acme"));
  const read = (): Settings => SettingsSchema.parse({ logs: readLogsSettings(db), general: readSection(db, "general"), nginx: readSection(db, "nginx"), acme: readAcme(), security: readSecuritySettings(db),
    updates: readUpdatesSettings(db), notifications: NotificationsSettingsSchema.parse(readSection(db, "notifications")), mcp: readSection(db, "mcp") });
  function writeSection(section: keyof typeof keys, value: object): void {
    for (const [field, key] of Object.entries(sectionKeys(section))) {
      const item: unknown = Reflect.get(value, field);
      db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = ?", [JSON.stringify(item), now().toISOString(), key]);
    }
  }
  function save<T>(work: () => T): T {
    db.execute("SAVEPOINT typed_settings");
    try { const result = work(); db.execute("RELEASE typed_settings"); return result; }
    catch (error) { db.execute("ROLLBACK TO typed_settings"); db.execute("RELEASE typed_settings"); throw error; }
  }
  function write(input: unknown, audit: (before: Settings, after: Settings) => void): { item: Settings; nginxChanged: boolean; sections: string[] } {
    const patch = SettingsPatchSchema.parse(input);
    if (patch.acme?.caBundlePath) caBundlePath(patch.acme.caBundlePath, dataDir, files);
    return save(() => {
      const before = read();
      const { captchaSecretKey, consoleEnrolKey, ...securityPatch } = patch.security ?? {};
      const security = SecuritySettingsSchema.parse({ ...before.security, ...securityPatch,
        trustedProxies: { ...before.security.trustedProxies, ...securityPatch.trustedProxies },
        geoip: { ...before.security.geoip, ...securityPatch.geoip } });
      if (securityPatch.adminHost) validateAdminHost(db, security.adminHost, now(), files, dataDir);
      const { githubTokenValue, nvdApiKeyValue, ...updatesPatch } = patch.updates ?? {};
      const updates = UpdatesSettingsSchema.parse({ ...before.updates, ...updatesPatch,
        githubToken: githubTokenValue === undefined ? before.updates.githubToken : githubTokenValue !== null,
        nvdApiKey: nvdApiKeyValue === undefined ? before.updates.nvdApiKey : nvdApiKeyValue !== null });
      const item = SettingsSchema.parse({ logs: { ...before.logs, ...patch.logs }, general: { ...before.general, ...patch.general }, nginx: { ...before.nginx, ...patch.nginx }, acme: { ...before.acme, ...patch.acme }, security, updates,
        notifications: { ...before.notifications, ...patch.notifications }, mcp: { ...before.mcp, ...patch.mcp } });
      let secretChanged = false;
      const sealedWrites = [["security.captcha_secret_enc", captchaSecretKey, true], ["security.console_enrol_key_enc", consoleEnrolKey, true],
        [updatesSecretKeys.githubToken, githubTokenValue, false], [updatesSecretKeys.nvdApiKey, nvdApiKeyValue, false]] as const;
      for (const [key, value, rendersNginx] of sealedWrites) {
        if (value === undefined) continue;
        const stored = storedSecret(db, key);
        if (stored === null && value === null) continue;
        secrets ??= createSecretBox(loadOrCreateMasterKey(dataDir, files));
        if (stored !== null && value !== null && secrets.open(stored, key) === value) continue;
        const sealed = value === null ? null : secrets.seal(value, key);
        db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = ?", [JSON.stringify(sealed), now().toISOString(), key]);
        if (rendersNginx) secretChanged = true;
      }
      const nginxChanged = before.logs.enabled !== item.logs.enabled || secretChanged || JSON.stringify(before.nginx) !== JSON.stringify(item.nginx) ||
        JSON.stringify(before.security) !== JSON.stringify(item.security);
      if (patch.logs) writeSection("logs", item.logs);
      if (patch.mcp) writeSection("mcp", item.mcp);
      if (patch.general) writeSection("general", item.general);
      if (patch.nginx) writeSection("nginx", item.nginx);
      if (patch.acme) writeSection("acme", item.acme);
      if (patch.security) writeSection("security", item.security);
      if (patch.updates) writeSection("updates", item.updates);
      if (patch.notifications) writeSection("notifications", item.notifications);
      audit(before, item);
      return { item, nginxChanged, sections: Object.entries(patch).filter(([, value]) => value !== undefined).map(([section]) => section) };
    });
  }
  function announce(sections: readonly string[]): void {
    for (const listener of [...listeners]) {
      try { listener([...sections]); } catch { }
    }
  }
  return {
    read, readAcme,
    onChange(this: void, listener: (sections: string[]) => void): () => void {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    preview(input: unknown) {
      db.execute("SAVEPOINT preview_settings");
      try { const { item, nginxChanged } = write(input, () => {}); return { item, nginxChanged }; }
      finally { db.execute("ROLLBACK TO preview_settings"); db.execute("RELEASE preview_settings"); }
    },
    writeAcme(input: unknown) {
      const patch = SettingsPatchSchema.shape.acme.unwrap().parse(input);
      if (patch.caBundlePath) caBundlePath(patch.caBundlePath, dataDir, files);
      return save(() => { const result = AcmeSettingsSchema.parse({ ...readAcme(), ...patch }); writeSection("acme", result); return result; });
    },
    write, announce,
    patch(input: unknown, audit: (before: Settings, after: Settings) => void) {
      const { sections, ...result } = write(input, audit);
      announce(sections);
      return result;
    },
  };
}

function validateAdminHost(db: DatabaseConnection, host: SecuritySettings["adminHost"], now: Date, files: FileSystem, dataDir: string): void {
  for (const [id, kind] of [[host.certificateId, "server"], [host.clientCaCertificateId, "client_ca"]] as const) {
    if (id === null) continue;
    const row = db.query("SELECT kind, status, not_after, domain_names FROM certificates WHERE id = ?", [id])[0];
    const cert = z.object({ kind: CertificateSchema.shape.kind, status: CertificateSchema.shape.status,
      not_after: CertificateSchema.shape.notAfter, domain_names: z.string().transform((text) => JSON.parse(text) as unknown).pipe(CertificateSchema.shape.domainNames) }).safeParse(row);
    if (!cert.success || cert.data.kind !== kind || cert.data.status !== "issued" || !cert.data.not_after || Date.parse(cert.data.not_after) <= now.getTime()) {
      throw new ApiError(400, "validation", "Admin host requires an issued, unexpired certificate of the appropriate kind");
    }
    if (!files.exists(join(dataDir, "certs", String(id), "fullchain.pem"), "file") ||
      (kind === "server" && !files.exists(join(dataDir, "certs", String(id), "privkey.pem"), "file"))) {
      throw new ApiError(400, "validation", "Admin host certificate files are unavailable");
    }
    if (kind === "server" && host.domainName !== null && !cert.data.domain_names.some((name) => name === host.domainName ||
      (name.startsWith("*.") && host.domainName?.slice(host.domainName.indexOf(".") + 1) === name.slice(2)))) {
      throw new ApiError(400, "validation", "Admin host certificate does not cover its domain");
    }
  }
  if (host.domainName !== null && db.query(`SELECT proxy_hosts.id FROM proxy_hosts, json_each(proxy_hosts.domain_names) WHERE json_each.value = ? UNION ALL
    SELECT redirection_hosts.id FROM redirection_hosts, json_each(redirection_hosts.domain_names) WHERE json_each.value = ? UNION ALL
    SELECT dead_hosts.id FROM dead_hosts, json_each(dead_hosts.domain_names) WHERE json_each.value = ? LIMIT 1`, [host.domainName, host.domainName, host.domainName]).length) {
    throw new ApiError(400, "validation", "Admin host domain is already used by a host");
  }
}
