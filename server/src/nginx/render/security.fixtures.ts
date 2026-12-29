import type { Certificate } from "@npc/shared";
import { emptyModel, goldenModels, proxyModel, resource } from "../fixtures";
import type { RenderModel } from ".";

export const serverCertificate: Certificate = {
  ...resource, id: 3, name: "Security test", kind: "server", provider: "custom", challenge: null, dnsCredentialId: null,
  domainNames: ["admin.test"], keyType: "ec256", status: "issued", notBefore: "2026-01-01T00:00:00.000Z",
  notAfter: "2099-01-01T00:00:00.000Z", issuer: "Test CA", serial: "01", fingerprintSha256: "ab".repeat(32),
  lastAttemptAt: null, nextRenewalCheckAt: null, renewedAt: null, lastError: null,
};
export const clientCertificate: Certificate = { ...serverCertificate, id: 4, kind: "client_ca", domainNames: [] };
export function securityModels(): Map<string, RenderModel> {
  const models = new Map<string, RenderModel>();
  for (const preset of ["relaxed", "standard", "strict"] as const) {
    const model = proxyModel(); model.proxyHosts[0]!.rateLimitPreset = preset;
    models.set(`rate-${preset}`, model);
  }
  for (const preset of ["basic", "strict", "custom"] as const) {
    const model = proxyModel();
    model.proxyHosts[0]!.headerPreset = preset;
    if (preset === "custom") model.proxyHosts[0]!.customCsp = "default-src https:; report-uri https://csp.test/$uri; sandbox {literal} \\end";
    models.set(`headers-${preset}`, model);
  }
  const hsts = proxyModel();
  Object.assign(hsts.proxyHosts[0]!, { certificateId: 3, hstsEnabled: true, hstsSubdomains: true, hstsPreload: true });
  models.set("hsts-preload", hsts);
  for (const mode of ["allow", "deny"] as const) {
    const model: RenderModel = proxyModel(); model.geoipAvailable = true; model.settings.security.geoip.enabled = true;
    Object.assign(model.proxyHosts[0]!, { geoMode: mode, geoCountries: ["TW", "US"] });
    models.set(`geo-${mode}`, model);
  }
  const missing = structuredClone(models.get("geo-deny")!); missing.geoipAvailable = false;
  models.set("geo-missing", missing);
  const auth = proxyModel(); auth.proxyHosts[0]!.forwardAuthUrl = "http://127.0.0.1:81/deny";
  models.set("forward-auth", auth);
  const authTls = structuredClone(auth); authTls.proxyHosts[0]!.forwardAuthUrl = "https://127.0.0.1:81/verify";
  models.set("forward-auth-tls", authTls);
  const mtls = proxyModel(); mtls.certificates = [clientCertificate]; mtls.proxyHosts[0]!.clientCaCertificateId = 4;
  models.set("mtls", mtls);
  const protocol: RenderModel = proxyModel(); protocol.proxyHosts[0]!.http3 = true;
  protocol.settings.security.proxyProtocolIn = true; protocol.settings.security.trustedProxies.manual = ["127.0.0.1/32", "::1"];
  models.set("proxy-protocol-in", protocol);
  const realIp: RenderModel = emptyModel();
  realIp.settings.security.trustedProxies = { manual: ["127.0.0.1/32"], cloudflare: true, cloudflareUpdatedAt: null };
  realIp.cloudflareCidrs = ["192.0.2.0/24", "2001:db8::/32"];
  models.set("trusted-proxies", realIp);
  const privacy = proxyModel(); privacy.settings.security.privacyLogging = true;
  models.set("privacy-log", privacy);
  for (const hardened of [false, true]) {
    const admin = emptyModel(); admin.certificates = [serverCertificate, clientCertificate];
    admin.settings.security.adminHost = { enabled: true, domainName: "admin.test", certificateId: 3,
      allowCidrs: hardened ? ["127.0.0.1/32", "::1"] : [], clientCaCertificateId: hardened ? 4 : null, http3: hardened };
    models.set(`admin-${hardened ? "hardened" : "simple"}`, admin);
  }
  const mixed: RenderModel = proxyModel(); mixed.geoipAvailable = true; mixed.settings.security.geoip.enabled = true;
  mixed.redirectionHosts = goldenModels().get("redirect-http")!.redirectionHosts;
  mixed.deadHosts = goldenModels().get("dead-http")!.deadHosts;
  for (const host of [...mixed.proxyHosts, ...mixed.redirectionHosts, ...mixed.deadHosts]) {
    Object.assign(host, { geoMode: "deny", geoCountries: ["TW"], headerPreset: "custom", customCsp: "default-src https:" });
  }
  models.set("mixed-host-ids", mixed);
  return models;
}
