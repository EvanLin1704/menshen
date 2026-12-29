import type { SessionInfo, SecuritySettings, UpdatesSettings, NotificationsSettings } from '@npc/shared';
export const sessionFixture: SessionInfo = {
  user: { id: 1, email: 'admin@example.test', name: 'Administrator', role: 'admin', isDisabled: false, totpEnabled: false, totpConfirmedAt: null, lastLoginAt: null, createdAt: '2026-10-29T00:00:00Z', updatedAt: '2026-10-29T00:00:00Z' },
  csrfToken: 'csrf-test-token', expiresAt: '2026-11-05T00:00:00Z', totpEnabled: false, language: 'zh-TW',
};

export const securitySettingsFixture: SecuritySettings = {
  paranoiaLevel: 1, appsecFailureAction: 'passthrough', appsecBodyLimitBytes: 1048576, captcha: null,
  communityBlocklist: false, proxyProtocolIn: false, privacyLogging: false, passkeyLogin: true,
  trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null },
  adminHost: { enabled: false, domainName: null, certificateId: null, allowCidrs: [], clientCaCertificateId: null, http3: false },
  geoip: { enabled: false, source: 'dbip-lite', edition: null, updatedAt: null },
  hub: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null },
};
export const httpSecurityFixture = { wafMode: 'off' as const, headerPreset: 'basic' as const, customCsp: '', hstsPreload: false, geoMode: 'off' as const, geoCountries: [] };
export const proxySecurityFixture = { ...httpSecurityFixture, wafRemediation: 'ban' as const, wafBodyInspection: true, wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null, rateLimitPreset: 'off' as const, forwardAuthUrl: null, clientCaCertificateId: null, proxyProtocolOut: false };

export const updatesSettingsFixture: UpdatesSettings = { checkEveryHours: 6, githubToken: false, nvdApiKey: false, manifestUrl: null, autoApply: { hubRules: true, geoip: true, cloudflare: true, ipsRules: true }, hubHour: 4 };
export const notificationsSettingsFixture: NotificationsSettings = { defaultThreshold: 'high', wafDigest: true, loginAnomalies: true };
