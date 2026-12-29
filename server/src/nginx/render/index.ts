import {
  LogsSettingsSchema, LOGS_DEFAULTS, AdvancedConfig, z, CertificateSchema, SecuritySettingsSchema, Cidr, DeadHostSchema, DefaultSiteSettingSchema, DomainName, ForwardHost,
  ForwardSchemeSchema, Hostname, HttpUrl, IdSchema, IpAddress, LocationPath, Port, ProxyHostSchema, RedirectionHostSchema, StreamSchema,
} from "@npc/shared";
import type { DeadHostRecord, ProxyHostRecord, RedirectionHostRecord } from "@npc/shared";
import { AccessListModelSchema } from "../model";
import type { AccessListModel, HostModel, UpstreamResolution } from "../model";
import * as crowdsec from "./crowdsec";
import { httpAccessLog, streamAccessLog, httpLogDefaults } from "./logs";
import { metricsHttp } from "./metrics";
import { CrowdsecRenderContextSchema } from "../../crowdsec/context";
import type { CrowdsecRenderContext } from "../../crowdsec/context";
import * as security from "./security";
import { htpasswd } from "../htpasswd";
import { resolver, upstreamAddress } from "./upstream";
import { STREAM_BANS_PATH } from "./stream-bans";
import { streamGeoip, streamRouting } from "./stream-geoip";

export type RenderedFiles = Map<string, string>;
export interface RenderModel extends HostModel, UpstreamResolution {
  generationId?: number;
  crowdsec: CrowdsecRenderContext;
  geoipAvailable?: boolean;
  cloudflareCidrs?: readonly string[];
}
export type HttpHost = ProxyHostRecord | RedirectionHostRecord | DeadHostRecord;

function quote(value: string): string {
  if (/[\s\p{Cc}"'\\${};#]/u.test(value)) throw new Error("Value cannot be represented as a literal nginx argument");
  return `"${value}"`;
}
const id = (value: number) => String(IdSchema.parse(value));
const port = (value: number) => String(Port.parse(value));
function host(value: string): string {
  const valid = ForwardHost.parse(value);
  return valid.includes(":") ? `[${valid}]` : valid;
}
function advanced(value: string): string {
  const valid = AdvancedConfig.parse(value);
  return valid ? `# --- advanced config (admin, nginx -t gated) ---\n${valid}\n# --- end advanced config (admin, nginx -t gated) ---\n` : "";
}
function block(header: string, body: string): string {
  let inAdvanced = false;
  const lines = body.split("\n").filter((line, index, all) => index < all.length - 1 || line !== "");
  const indented = lines.map((line) => {
    if (line.trim() === "# --- end advanced config (admin, nginx -t gated) ---") inAdvanced = false;
    const result = inAdvanced ? line : `    ${line}`;
    if (line.trim() === "# --- advanced config (admin, nginx -t gated) ---") inAdvanced = true;
    return result;
  });
  return `${header} {\n${indented.join("\n")}\n}\n`;
}
const securityHeaders = 'add_header X-Content-Type-Options "nosniff" always;\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;\nadd_header X-Frame-Options "DENY" always;\n';
function acme(context: RenderModel["crowdsec"], forwardAuth = false): string {
  return block("location ^~ /.well-known/acme-challenge/", 'root /data/acme/webroot;\ndefault_type text/plain;\nauth_basic off;\nallow all;\n' + (forwardAuth ? "auth_request off;\n" : "") + crowdsec.serverLevel("acme", context));
}
const bootstrap = 'ssl_certificate /data/certs/bootstrap/cert.pem;\nssl_certificate_key /data/certs/bootstrap/key.pem;\n';
const tlsEnabled = (value: HttpHost) => value.certificateId !== null || value.sslForced || value.http3 || value.hstsEnabled || ("clientCaCertificateId" in value && value.clientCaCertificateId !== null);
function certificate(value: HttpHost): string {
  return value.certificateId === null ? bootstrap :
    `ssl_certificate "/data/certs/${id(value.certificateId)}/fullchain.pem";\nssl_certificate_key "/data/certs/${id(value.certificateId)}/privkey.pem";\n`;
}
function headers(value: HttpHost, tls: boolean, publicPort: number): string {
  let text = securityHeaders;
  if (tls && value.http3) text += `add_header Alt-Svc 'h3=":${port(publicPort)}"; ma=86400' always;\n`;
  if (tls && value.hstsEnabled) text += `add_header Strict-Transport-Security "max-age=31536000${value.hstsSubdomains ? "; includeSubDomains" : ""}${value.hstsSubdomains && value.hstsPreload ? "; preload" : ""}" always;\n`;
  return text;
}
function responseLocation(context: RenderModel["crowdsec"], code: number, target?: { nginx: string; lua: string }): string {
  if (!context.enabled) return block("location /", `return ${code}${target ? ` "${target.nginx}"` : ""};\n`);
  const response = !target ? `return ngx.exit(${code})\n` : code === 300 ?
    `ngx.status = 300\nngx.header.content_type = "text/plain"\nngx.print(${target.lua})\nreturn ngx.exit(ngx.OK)\n` :
    `return ngx.redirect(${target.lua}, ${code})\n`;
  return block("location /", block("content_by_lua_block", response));
}
function forcedRedirect(publicPort: number, context: RenderModel["crowdsec"]): string {
  const suffix = publicPort === 443 ? "" : `:${port(publicPort)}`;
  return responseLocation(context, 301, {
    nginx: `https://$host${suffix}$request_uri`,
    lua: `"https://" .. ngx.var.host .. "${suffix}" .. ngx.var.request_uri`,
  });
}
function servers(value: HttpHost, model: RenderModel, content: string): string {
  const publicPort = model.publicHttpsPort;
  const suffix = security.listenOptions(model.settings.security);
  const geoHost = model.geoipAvailable ? value : { ...value, geoMode: "off" as const };
  const kind = "forwardHost" in value ? "proxy" : "forwardDomainName" in value ? "redirection" : "dead";
  const metricsId = `${kind}:${id(value.id)}`;
  const serverSecurity = (tls: boolean) => `set $npc_host_id "${metricsId}";\n` + httpLogDefaults(kind) + crowdsec.serverLevel(value, model.crowdsec) + security.serverLevel(
    !tls && "clientCaCertificateId" in geoHost ? { ...geoHost, clientCaCertificateId: null } : geoHost, model.settings.security, model);
  const mtls = "clientCaCertificateId" in value && value.clientCaCertificateId !== null;
  if (mtls && !model.certificates.some((certificate) => certificate.id === value.clientCaCertificateId && certificate.kind === "client_ca")) {
    throw new Error("Client authentication requires a client CA certificate");
  }
  const names = value.domainNames.map((name) => quote(DomainName.parse(name))).join(" ");
  const plain = block("server", `listen 80${suffix};\nserver_name ${names};\n${serverSecurity(false)}${headers(value, false, publicPort)}${acme(model.crowdsec, "forwardAuthUrl" in value && value.forwardAuthUrl !== null)}${value.sslForced || mtls ? forcedRedirect(publicPort, model.crowdsec) : content}${advanced(value.advancedConfig)}`);
  if (!tlsEnabled(value)) return plain;
  return plain + "\n" + block("server", `listen 443 ssl${suffix};\n${value.http3 ? "listen 443 quic;\n" : ""}server_name ${names};\n${serverSecurity(true)}${certificate(value)}${headers(value, true, publicPort)}${content}${advanced(value.advancedConfig)}`);
}
function defaultSite(model: HostModel): string {
  const suffix = security.listenOptions(model.settings.security);
  const serverSecurity = "set $npc_host_id 0;\n" + httpLogDefaults("default") + crowdsec.serverLevel("default", model.crowdsec);
  const setting = DefaultSiteSettingSchema.parse(model.defaultSite);
  const quic = setting.mode === "landing" || (model.settings.security.adminHost.enabled && model.settings.security.adminHost.http3) || [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts].some((value) => value.enabled && value.http3);
  let content: string;
  switch (setting.mode) {
    case "close_444": content = responseLocation(model.crowdsec, 444); break;
    case "not_found": content = responseLocation(model.crowdsec, 404); break;
    case "redirect": {
      const target = quote(HttpUrl.parse(setting.redirectUrl));
      content = responseLocation(model.crowdsec, 301, { nginx: target.slice(1, -1), lua: target }); break;
    }
    case "landing": content = 'root /usr/share/npc/www;\nindex index.html;\nadd_header Cache-Control "no-store" always;\n' + block("location /", "try_files $uri $uri/ =404;\n"); break;
  }
  return block("server", `listen 80 default_server${suffix};\nserver_name _;\n${serverSecurity}${securityHeaders}${acme(model.crowdsec)}${content}`) + "\n" +
    block("server", `listen 443 ssl default_server${suffix};\n${quic ? "listen 443 quic reuseport default_server;\n" : ""}server_name _;\n${serverSecurity}${securityHeaders}${setting.mode === "close_444" ? "ssl_reject_handshake on;\n" : bootstrap + (quic ? `add_header Alt-Svc 'h3=":${port(model.publicHttpsPort)}"; ma=86400' always;\n` : "") + content}`);
}
function access(value: AccessListModel, root: string): string {
  let text = value.clients.map((client) => `${client.directive === "allow" ? "allow" : "deny"} ${quote(Cidr.parse(client.address))};\n`).join("");
  if (value.clients.length) text += "deny all;\n";
  if (value.auth.length) text += `auth_basic "Restricted";\nauth_basic_user_file "${root}/http/access-list-${id(value.id)}.htpasswd";\n`;
  return text || "# Empty access list\n";
}
function proxyContent(value: ProxyHostRecord, accessList: AccessListModel | undefined, root: string, model: RenderModel): string {
  if (value.forwardAuthUrl !== null && accessList?.satisfyAny) throw new Error("Forward-auth cannot be combined with satisfy-any access lists; nginx would allow authentication bypass");
  const policy = accessList ? `satisfy ${accessList.satisfyAny ? "any" : "all"};\ninclude "${root}/http/access/access-list-${id(accessList.id)}.conf";\n` : "";
  const proxy = (scheme: string, address: string, number: number, locationId?: number) => {
    const target = upstreamAddress(address, model, locationId === undefined ? "proxy" : "location", value.id, locationId);
    return target.setup + `proxy_pass "${ForwardSchemeSchema.parse(scheme)}://${target.address}:${port(number)}";\nproxy_http_version 1.1;\nproxy_set_header Host $host;\nproxy_set_header X-Forwarded-Scheme $scheme;\nproxy_set_header X-Forwarded-Proto $scheme;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\nproxy_set_header X-Real-IP $remote_addr;\n` +
    (value.allowWebsocketUpgrade ? 'proxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection $npc_connection_upgrade;\n' : 'proxy_set_header Connection "";\n') +
    (accessList && !accessList.passAuth ? 'proxy_set_header Authorization "";\n' : "") +
    (value.forwardAuthUrl !== null ? 'proxy_set_header Remote-User $npc_auth_user;\nproxy_set_header Remote-Email $npc_auth_email;\nproxy_set_header Remote-Groups $npc_auth_groups;\n' : "") +
    (value.clientCaCertificateId !== null ? 'proxy_set_header X-Client-Cert-Subject $ssl_client_s_dn;\n' : "") +
    (scheme === "https" ? `proxy_ssl_server_name on;\nproxy_ssl_name ${quote(ForwardHost.parse(address))};\n` : "");
  };
  const location = (path: string, scheme: string, address: string, number: number, snippet: string, locationId?: number) => {
    const body = policy + proxy(scheme, address, number, locationId);
    const assets = value.cachingEnabled ? block('location ~* "\\.(?:css|js|jpe?g|gif|png|ico|webp|svg|woff2?|ttf|eot)$"', body + "expires 30d;\n" + (model.settings.logs?.enabled ? "access_log /data/logs/access/http.log npc_access buffer=64k flush=5s;\n" : "access_log off;\n")) : "";
    return block(`location ${quote(LocationPath.parse(path))}`, body + assets + advanced(snippet));
  };
  const errors = "error_page 502 503 504 /.npc-error/5xx.html;\n" + block("location = /.npc-error/5xx.html",
    "internal;\nalias /usr/share/npc/errors/5xx.html;\ndefault_type text/html;\ncharset utf-8;\nauth_basic off;\nauth_request off;\nallow all;\n");
  return errors + (value.locations.some((entry) => entry.path === "/") ? "" : location("/", value.forwardScheme, value.forwardHost, value.forwardPort, "")) +
    [...value.locations].sort((a, b) => a.position - b.position || a.id - b.id).map((entry) => location(entry.path, entry.forwardScheme, entry.forwardHost, entry.forwardPort, entry.advancedConfig, entry.id)).join("\n");
}
function logFormat(privacy: boolean): string {
  return `log_format npc_json escape=json
    '{"time_iso8601":"$time_iso8601","remote_addr":"${privacy ? "$npc_log_addr" : "$remote_addr"}",'
    '"request_id":"$request_id","host":"$host","request_method":"$request_method",'
    '"request_uri":"$request_uri","server_protocol":"$server_protocol",'
    '"status":$status,"body_bytes_sent":$body_bytes_sent,"request_time":$request_time,'
    '"upstream_response_time":"$upstream_response_time","http_referer":"$http_referer",'
    '"http_user_agent":"$http_user_agent","ssl_protocol":"$ssl_protocol","ssl_cipher":"$ssl_cipher"}';
access_log /dev/$npc_stdout npc_json;

`;
}
export function renderGeneration(input: RenderModel): RenderedFiles {
  const model: RenderModel = {
    proxyHosts: input.proxyHosts.map((value) => ProxyHostSchema.parse(value)),
    redirectionHosts: input.redirectionHosts.map((value) => RedirectionHostSchema.parse(value)),
    deadHosts: input.deadHosts.map((value) => DeadHostSchema.parse(value)),
    streams: input.streams.map((value) => StreamSchema.parse(value)),
    accessLists: input.accessLists.map((value) => AccessListModelSchema.parse(value)),
    settings: { security: SecuritySettingsSchema.parse(input.settings.security), logs: LogsSettingsSchema.parse(input.settings.logs ?? LOGS_DEFAULTS) },
    crowdsec: CrowdsecRenderContextSchema.parse(input.crowdsec),
    certificates: input.certificates.map((value) => CertificateSchema.parse(value)),
    defaultSite: DefaultSiteSettingSchema.parse(input.defaultSite), publicHttpsPort: Port.parse(input.publicHttpsPort),
    geoipAvailable: z.boolean().parse(input.geoipAvailable ?? false),
    cloudflareCidrs: z.array(Cidr).max(10000).parse(input.cloudflareCidrs ?? []),
    nameservers: z.array(IpAddress).max(10000).parse(input.nameservers ?? []),
    hosts: z.array(Hostname).max(100000).parse(input.hosts ?? []),
  };
  const root = `/data/nginx/gen-${id(input.generationId ?? 1)}`;
  const files: RenderedFiles = new Map();
  files.set("http/00-default.conf", logFormat(model.settings.security.privacyLogging) + httpAccessLog(model) + resolver(model) + metricsHttp() + "\n" + 'map $http_upgrade $npc_connection_upgrade {\n    default "upgrade";\n    "" "close";\n}\n\n' + defaultSite(model));
  const admin = security.adminHost(model.settings.security, model.certificates)
    ?.replace("proxy_set_header Host $host;", `proxy_set_header Host $host${model.publicHttpsPort === 443 ? "" : `:${port(model.publicHttpsPort)}`};`)
    .replace("listen 443 quic;", `listen 443 quic;\n    add_header Alt-Svc 'h3=":${port(model.publicHttpsPort)}"; ma=86400' always;`)
    .replace(/^(    server_name [^\n]*\n)/m, (line) => line + "    set $npc_host_id 0;\n" + httpLogDefaults("admin").split("\n").filter(Boolean).map((entry) => `    ${entry}\n`).join("") + crowdsec.serverLevel("admin", model.crowdsec).split("\n").filter(Boolean).map((entry) => `    ${entry}\n`).join(""));
  for (const [path, content] of [
    ["http/00-crowdsec.conf", crowdsec.httpLevel(model.crowdsec)],
    ["http/01-security.conf", security.httpLevel(model, model.settings.security, { geoipAvailable: model.geoipAvailable ?? false })],
    ["http/00-admin.conf", admin],
    ["crowdsec/bouncer.conf", crowdsec.bouncerConfig(model.crowdsec)],
  ] as const) if (content) files.set(path, content);
  const accessLists = new Map(model.accessLists.map((value) => [value.id, value]));
  const used = new Set(model.proxyHosts.filter((value) => value.enabled).flatMap((value) => value.accessListId === null ? [] : [value.accessListId]));
  for (const key of [...used].sort((a, b) => a - b)) {
    const value = accessLists.get(key);
    if (!value) throw new Error(`Missing access list ${id(key)}`);
    files.set(`http/access/access-list-${id(key)}.conf`, access(value, root));
    files.set(`http/access-list-${id(key)}.htpasswd`, htpasswd(value.auth));
  }
  for (const value of model.proxyHosts.filter((entry) => entry.enabled).sort((a, b) => a.id - b.id)) {
    files.set(`http/proxy-${id(value.id)}.conf`, servers(value, model, proxyContent(value, accessLists.get(value.accessListId ?? 0), root, model)));
  }
  for (const value of model.redirectionHosts.filter((entry) => entry.enabled).sort((a, b) => a.id - b.id)) {
    const scheme = value.forwardScheme === "auto" ? "$scheme" : ForwardSchemeSchema.parse(value.forwardScheme);
    const address = host(value.forwardDomainName);
    const target = {
      nginx: `${scheme}://${address}${value.preservePath ? "$request_uri" : ""}`,
      lua: `${value.forwardScheme === "auto" ? "ngx.var.scheme" : quote(scheme)} .. ${quote(`://${address}`)}${value.preservePath ? " .. ngx.var.request_uri" : ""}`,
    };
    files.set(`http/redirect-${id(value.id)}.conf`, servers(value, model, responseLocation(model.crowdsec, value.forwardHttpCode, target)));
  }
  for (const value of model.deadHosts.filter((entry) => entry.enabled).sort((a, b) => a.id - b.id)) {
    files.set(`http/dead-${id(value.id)}.conf`, servers(value, model, responseLocation(model.crowdsec, 404)));
  }
  if (model.streams.some((entry) => entry.enabled)) files.set("stream/00-resolver.conf", resolver(model));
  const countryRules = model.settings.security.geoip.enabled && model.geoipAvailable === true &&
    model.streams.some((entry) => entry.enabled && entry.geoMode !== "off");
  const streamLogging = model.settings.logs?.enabled === true && model.streams.some((entry) => entry.enabled);
  if (streamLogging) files.set("stream/00-access.conf", streamAccessLog(model));
  if (countryRules) files.set("stream/00-geoip.conf", streamGeoip());
  for (const value of model.streams.filter((entry) => entry.enabled).sort((a, b) => a.id - b.id)) {
    const protection = (value.crowdsecBans && model.crowdsec.enabled ? `include ${STREAM_BANS_PATH};\n` : "") +
      value.allowedSources.map((source) => `allow ${Cidr.parse(source)};\n`).join("") + (value.allowedSources.length ? "deny all;\n" : "");
    const stream = (udp: boolean) => {
      const target = streamRouting(value, model, udp, countryRules);
      return target.map + block("server", `listen ${port(value.incomingPort)}${udp ? " udp" : ""};\nset $npc_stream_id ${id(value.id)};\n${protection}${target.setup}proxy_pass ${target.destination};\n`);
    };
    files.set(`stream/stream-${id(value.id)}.conf`, (value.tcpForwarding ? stream(false) : "") + (value.udpForwarding ? stream(true) : ""));
  }
  if ([...files.values()].some((content) => content.length > 8388608)) throw new Error("Rendered file exceeds 8 MiB");
  if (files.size > 10000) throw new Error("Too many rendered files");
  return new Map([...files].sort(([a], [b]) => a.localeCompare(b, "en")));
}
