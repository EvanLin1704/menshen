import { CertificateSchema, Cidr, CountryCodes, CustomCsp, HttpUrl, IdSchema, Port, SecuritySettingsSchema, z } from "@npc/shared";
import type { Certificate, SecuritySettings } from "@npc/shared";
import type { HttpHost, RenderModel } from ".";
import type { UpstreamResolution } from "../model";
import { upstreamAddress } from "./upstream";

type Preset = "relaxed" | "standard" | "strict";
function preset(value: Preset) {
  switch (value) {
    case "relaxed": return { rate: 30, burst: 60, connections: 50 };
    case "standard": return { rate: 10, burst: 20, connections: 20 };
    case "strict": return { rate: 3, burst: 5, connections: 10 };
  }
}
const basicHeaders = 'add_header X-Content-Type-Options "nosniff" always;\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;\nadd_header X-Frame-Options "DENY" always;\n';
const strictHeaders = 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;\nadd_header Cross-Origin-Opener-Policy "same-origin" always;\n';
const strictCsp = `"default-src 'self'; frame-ancestors 'none'; base-uri 'self'"`;
const id = (value: number) => String(IdSchema.parse(value));
function key(host: HttpHost): string {
  return `${"forwardHost" in host ? "proxy" : "forwardDomainName" in host ? "redirect" : "dead"}_${id(host.id)}`;
}
function zones(name: string, value: Preset): string {
  return `limit_req_zone $binary_remote_addr zone=npc_req_${name}:10m rate=${preset(value).rate}r/s;\nlimit_conn_zone $binary_remote_addr zone=npc_conn_${name}:10m;\n`;
}
function limits(name: string, value: Preset): string {
  const { burst, connections } = preset(value);
  return `limit_req zone=npc_req_${name} burst=${burst} nodelay;\nlimit_conn npc_conn_${name} ${connections};\nlimit_req_status 429;\nlimit_conn_status 429;\n`;
}
function literal(value: string): string {
  return `"${CustomCsp.parse(value).replaceAll("\\", "\\\\")}"`;
}
function url(value: string): string {
  const valid = HttpUrl.parse(value);
  if (/[\s\p{Cc}"'\\${};#]/u.test(valid)) throw new Error("Forward-auth URL cannot be represented as a literal nginx argument");
  return `"${valid}"`;
}
export function httpLevel(model: RenderModel, settings: SecuritySettings, options: { geoipAvailable: boolean }): string {
  settings = SecuritySettingsSchema.parse(settings);
  const hosts = [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts].filter((host) => host.enabled);
  let text = "";
  if (model.proxyHosts.some((host) => host.enabled && host.forwardAuthUrl !== null)) {
    const tlsPort = model.publicHttpsPort === 443 ? "" : `:${Port.parse(model.publicHttpsPort)}`;
    text += `map $scheme $npc_auth_fallback_authority {\n    default $host;\n    https "$host${tlsPort}";\n}\nmap $http_host $npc_auth_authority {\n    default $http_host;\n    "" $npc_auth_fallback_authority;\n}\n`;
  }
  for (const host of model.proxyHosts.filter((host) => host.enabled).sort((a, b) => a.id - b.id)) {
    if (host.rateLimitPreset !== "off") text += zones(id(host.id), host.rateLimitPreset);
  }
  if (settings.adminHost.enabled) {
    text += zones("admin", "relaxed");
    text += `map $upstream_http_content_security_policy $npc_admin_csp {\n    default $upstream_http_content_security_policy;\n    "" ${strictCsp};\n}\n`;
  }
  if (settings.geoip.enabled && options.geoipAvailable) {
    text += 'geoip2 /data/geoip/dbip-country-lite.mmdb {\n    auto_reload 1h;\n    $npc_geo_country country iso_code;\n}\n';
    for (const host of hosts) if (host.geoMode !== "off") {
      const countries = CountryCodes.parse(host.geoCountries).sort();
      if (!countries.length) throw new Error("Geo mode requires at least one country");
      text += `map $npc_geo_country $npc_geo_block_${key(host)} {\n    default ${host.geoMode === "allow" ? 1 : 0};\n` +
        countries.map((country) => `    ${country} ${host.geoMode === "allow" ? 0 : 1};\n`).join("") + "}\n";
    }
  }
  for (const host of hosts) if (host.headerPreset === "custom" && host.customCsp) {
    text += `geo $npc_csp_${key(host)} {\n    default ${literal(host.customCsp)};\n}\n`;
  }
  const proxies = [...new Set([...settings.trustedProxies.manual,
    ...(settings.trustedProxies.cloudflare ? z.array(Cidr).max(10000).parse(model.cloudflareCidrs ?? []) : [])])].sort();
  text += proxies.map((cidr) => `set_real_ip_from ${Cidr.parse(cidr)};\n`).join("");
  if (settings.proxyProtocolIn) text += "real_ip_header proxy_protocol;\nreal_ip_recursive on;\n";
  else if (proxies.length) text += "real_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n";
  if (settings.privacyLogging) text += `map $remote_addr $npc_log_addr {
    default "::";
    "~^(?<npc_v4>[0-9]+\\.[0-9]+\\.[0-9]+)\\.[0-9]+$" $npc_v4.0;
    "~^(?<npc_v6>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}):" $npc_v6::;
    "~^(?<npc_v6_two>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4})::" $npc_v6_two:0::;
    "~^(?<npc_v6_one>[0-9a-fA-F]{1,4})::" $npc_v6_one:0:0::;
}
`;
  return text;
}
export function serverLevel(host: HttpHost, settings: SecuritySettings, facts: UpstreamResolution = {}): string {
  let text = settings.geoip.enabled && host.geoMode !== "off" ? `if ($npc_geo_block_${key(host)}) { return 403; }\n` : "";
  if ("rateLimitPreset" in host && host.rateLimitPreset !== "off") text += limits(id(host.id), host.rateLimitPreset);
  if (host.headerPreset !== "basic") {
    const csp = host.headerPreset === "strict" ? strictCsp : host.customCsp ? `$npc_csp_${key(host)}` : null;
    if (csp) text += `add_header Content-Security-Policy ${csp} always;\n`;
    text += strictHeaders;
  }
  if ("clientCaCertificateId" in host && host.clientCaCertificateId !== null) text += clientAuth(host.clientCaCertificateId);
  if ("forwardAuthUrl" in host && host.forwardAuthUrl !== null) {
    const literalUrl = url(host.forwardAuthUrl);
    const hostname = new URL(host.forwardAuthUrl).hostname.replace(/^\[|\]$/g, "");
    const target = upstreamAddress(hostname, facts, "auth", host.id);
    const authUrl = target.setup ? literalUrl.replace(`://${hostname}`, `://${target.address}`) : literalUrl;
    text += 'auth_request /npc-forward-auth;\nauth_request_set $npc_auth_user $upstream_http_remote_user;\nauth_request_set $npc_auth_email $upstream_http_remote_email;\nauth_request_set $npc_auth_groups $upstream_http_remote_groups;\n';
    text += `location = /npc-forward-auth {
    internal;
    auth_request off;
${target.setup ? `    ${target.setup}` : ""}    proxy_pass ${authUrl};
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $proxy_host;
    proxy_set_header X-Original-URL $scheme://$npc_auth_authority$request_uri;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $npc_auth_authority;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
${host.forwardAuthUrl.startsWith("https:") ? '    proxy_ssl_server_name on;\n    proxy_ssl_verify on;\n    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n' : ""}}
`;
  }
  if ("proxyProtocolOut" in host && host.proxyProtocolOut) throw new Error("HTTP upstream PROXY protocol is unsupported by nginx; proxy_protocol is a stream directive");
  return text;
}
function clientAuth(ca: number): string {
  return `ssl_client_certificate "/data/certs/${id(ca)}/fullchain.pem";\nssl_verify_client on;\nssl_verify_depth 2;\n`;
}
export function adminHost(settings: SecuritySettings, certificates: readonly Certificate[]): string | null {
  const admin = SecuritySettingsSchema.parse(settings).adminHost;
  if (!admin.enabled) return null;
  const certificate = certificates.map((value) => CertificateSchema.parse(value)).find((value) => value.id === admin.certificateId);
  if (certificate?.kind !== "server" || certificate.status !== "issued") throw new Error("Admin host requires an issued server certificate");
  if (admin.clientCaCertificateId !== null && !certificates.some((value) => value.id === admin.clientCaCertificateId && value.kind === "client_ca")) {
    throw new Error("Admin host requires a client CA certificate");
  }
  let body = `listen 443 ssl${listenOptions(settings)};\n${admin.http3 ? "listen 443 quic;\n" : ""}server_name "${admin.domainName}";\n` +
    `ssl_certificate "/data/certs/${id(certificate.id)}/fullchain.pem";\nssl_certificate_key "/data/certs/${id(certificate.id)}/privkey.pem";\n` +
    limits("admin", "relaxed") + basicHeaders + 'add_header Content-Security-Policy $npc_admin_csp always;\n' + strictHeaders;
  if (admin.allowCidrs.length) body += admin.allowCidrs.map((cidr) => `allow ${Cidr.parse(cidr)};\n`).join("") + "deny all;\n";
  if (admin.clientCaCertificateId !== null) body += clientAuth(admin.clientCaCertificateId);
  body += `location / {
    proxy_pass http://127.0.0.1:81;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Connection "";
    proxy_hide_header Content-Security-Policy;
}
`;
  return `server {\n${body.trimEnd().split("\n").map((line) => `    ${line}`).join("\n")}\n}\n`;
}
export function listenOptions(settings: SecuritySettings): string {
  return settings.proxyProtocolIn ? " proxy_protocol" : "";
}
