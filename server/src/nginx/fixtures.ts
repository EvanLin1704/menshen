import { LOGS_DEFAULTS } from "@npc/shared";
import type { SecuritySettings } from "@npc/shared";
import type { HostModel } from "./model";

export const resource = { id: 1, ownerUserId: 1, createdAt: "2026-10-29T00:00:00Z", updatedAt: "2026-10-29T00:00:00Z" };
export const tls = { certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false };
export const httpSecurity = { wafMode: "off" as const, headerPreset: "basic" as const, customCsp: "", hstsPreload: false, geoMode: "off" as const, geoCountries: [] };
export const proxySecurity = { ...httpSecurity, wafRemediation: "ban" as const, wafBodyInspection: true, wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null, rateLimitPreset: "off" as const, forwardAuthUrl: null, clientCaCertificateId: null, proxyProtocolOut: false, healthCheck: false, healthCheckPath: "/" };
export const securitySettings: SecuritySettings = {
  paranoiaLevel: 1, appsecFailureAction: "passthrough", appsecBodyLimitBytes: 1048576, captcha: null,
  communityBlocklist: false, proxyProtocolIn: false, trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null },
  privacyLogging: false, adminHost: { enabled: false, domainName: null, certificateId: null, allowCidrs: [], clientCaCertificateId: null, http3: false },
  geoip: { enabled: false, source: "dbip-lite", edition: null, updatedAt: null }, hub: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null }, passkeyLogin: true,
};
export function emptyModel(): HostModel {
  return { proxyHosts: [], redirectionHosts: [], deadHosts: [], streams: [], accessLists: [], defaultSite: { mode: "close_444" }, publicHttpsPort: 18443, certificates: [], settings: { security: structuredClone(securitySettings), logs: { ...LOGS_DEFAULTS } }, crowdsec: { enabled: false, apiKey: null } };
}
export function proxyModel(): HostModel {
  return { ...emptyModel(), proxyHosts: [{ ...resource, ...tls, ...proxySecurity, domainNames: ["acceptance.test"], forwardScheme: "http", forwardHost: "127.0.0.1", forwardPort: 18099,
    allowWebsocketUpgrade: false, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] }] };
}
export function goldenModels(): Map<string, HostModel> {
  const all = new Map<string, HostModel>();
  for (const mode of ["close_444", "landing", "not_found", "redirect"] as const) {
    all.set(`default-${mode}`, { ...emptyModel(), defaultSite: mode === "redirect" ? { mode, redirectUrl: "https://example.test/path?x=1%20two" } : { mode } });
  }
  all.set("proxy-http", proxyModel());
  const tlsProxy = proxyModel();
  const host = tlsProxy.proxyHosts[0];
  if (!host) throw new Error("Missing fixture");
  host.certificateId = 3; host.sslForced = true;
  all.set("proxy-tls-no-http3", structuredClone(tlsProxy));
  host.http3 = true; host.hstsEnabled = true; host.hstsSubdomains = true;
  host.allowWebsocketUpgrade = true; host.cachingEnabled = true; host.blockExploits = true;
  host.advancedConfig = "client_max_body_size 2m;";
  host.locations = [{ id: 2, proxyHostId: 1, position: 0, path: "/api/", forwardScheme: "https", forwardHost: "::1", forwardPort: 9443, advancedConfig: "proxy_read_timeout 60s;" }];
  host.accessListId = 1;
  tlsProxy.accessLists = [{ ...resource, name: "Private", satisfyAny: false, passAuth: false,
    clients: [{ directive: "allow", address: "127.0.0.1/32" }, { directive: "deny", address: "192.0.2.0/24" }],
    auth: [{ username: "tester", passwordHash: "$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234" }] }];
  all.set("proxy-full", structuredClone(tlsProxy));
  const list = tlsProxy.accessLists[0];
  if (!list) throw new Error("Missing fixture");
  list.satisfyAny = true; list.passAuth = true;
  all.set("proxy-access-any-pass-auth", tlsProxy);
  for (const encrypted of [false, true]) {
    all.set(`redirect-${encrypted ? "tls" : "http"}`, { ...emptyModel(), redirectionHosts: [{ ...resource, ...tls, ...httpSecurity, certificateId: encrypted ? 3 : null,
      http3: encrypted, sslForced: encrypted, hstsEnabled: encrypted, domainNames: ["redirect.test"], forwardScheme: encrypted ? "https" : "auto", forwardDomainName: "::1",
      forwardHttpCode: 301, preservePath: !encrypted, blockExploits: false, advancedConfig: "", enabled: true }] });
    all.set(`dead-${encrypted ? "tls" : "http"}`, { ...emptyModel(), deadHosts: [{ ...resource, ...tls, ...httpSecurity, certificateId: encrypted ? 3 : null,
      http3: encrypted, hstsEnabled: encrypted, domainNames: ["dead.test"], advancedConfig: "", enabled: true }] });
  }
  all.set("stream-both", { ...emptyModel(), streams: [{ ...resource, incomingPort: 19001, forwardingHost: "::1", forwardingPort: 19002, tcpForwarding: true, udpForwarding: true, enabled: true, allowedSources: [], crowdsecBans: true, geoMode: "off", geoCountries: [], healthCheck: false }] });
  return all;
}
