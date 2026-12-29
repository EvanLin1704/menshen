import {
  AccessListSchema, CertificateSchema, DeadHostSchema, DefaultSiteSettingSchema, LocationSchema,
  Hostname, IpAddress, Port, ProxyHostSchema, RedirectionHostSchema, StreamSchema, z,
} from "@npc/shared";
import type { AccessList, DeadHostRecord, DefaultSiteSetting, ProxyHostRecord, RedirectionHostRecord, StreamRecord, Certificate, SecuritySettings, LogsSettings } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import { readSecuritySettings, readLogsSettings } from "../settings/service";
import { disabledContext } from "../crowdsec/context";
import { PasswordHash } from "./htpasswd";

export interface UpstreamResolution {
  nameservers?: readonly string[];
  hosts?: readonly string[];
}

export function readUpstreamResolution(files: Pick<FileSystem, "exists" | "readText">): Required<UpstreamResolution> {
  const lines = (path: string): string[][] => {
    try {
      return files.exists(path, "file")
        ? files.readText(path).split(/\r?\n/).map((line) => line.split(path === "/etc/resolv.conf" ? /[;#]/ : /#/)[0]!.trim().split(/\s+/)) : [];
    } catch {
      return [];
    }
  };
  const nameservers = new Set<string>();
  for (const [directive, address, extra] of lines("/etc/resolv.conf")) {
    if (directive === "nameserver" && address && extra === undefined && IpAddress.safeParse(address).success) nameservers.add(address);
  }
  const hosts = new Set<string>();
  for (const [address, ...aliases] of lines("/etc/hosts")) {
    if (!IpAddress.safeParse(address).success) continue;
    for (const alias of aliases) {
      const name = Hostname.safeParse(alias.toLowerCase());
      if (name.success) hosts.add(name.data);
    }
  }
  return { nameservers: nameservers.size ? [...nameservers] : ["127.0.0.11"], hosts: [...hosts].sort() };
}

export const AccessListModelSchema = AccessListSchema.extend({
  auth: z.array(z.strictObject({ username: AccessListSchema.shape.auth.element.shape.username, passwordHash: PasswordHash })).max(1000),
});
export type AccessListModel = Omit<AccessList, "auth"> & { auth: { username: string; passwordHash: string }[] };
export interface HostModel {
  proxyHosts: ProxyHostRecord[];
  redirectionHosts: RedirectionHostRecord[];
  deadHosts: DeadHostRecord[];
  streams: StreamRecord[];
  accessLists: AccessListModel[];
  defaultSite: DefaultSiteSetting;
  publicHttpsPort: number;
  certificates: Certificate[];
  settings: { security: SecuritySettings; logs: LogsSettings };
  crowdsec: { enabled: boolean; apiKey: string | null };
}
export interface HostModelRepository {
  listEnabledProxyHosts(): ProxyHostRecord[];
  listEnabledRedirectionHosts(): RedirectionHostRecord[];
  listEnabledDeadHosts(): DeadHostRecord[];
  listEnabledStreams(): StreamRecord[];
  listAccessLists(): AccessListModel[];
  defaultSite(): DefaultSiteSetting;
  publicHttpsPort(): number;
  load(): HostModel;
}
const booleans = new Set(["ssl_forced", "http3", "hsts_enabled", "hsts_subdomains", "allow_websocket_upgrade",
  "block_exploits", "caching_enabled", "enabled", "preserve_path", "tcp_forwarding", "udp_forwarding", "satisfy_any", "pass_auth",
  "hsts_preload", "waf_body_inspection", "proxy_protocol_out", "crowdsec_bans", "health_check"]);
export function camelRow(row: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(row).map(([key, value]) => {
    let decoded: unknown = value;
    if (booleans.has(key)) decoded = z.union([z.literal(0), z.literal(1)]).parse(value) === 1;
    if (key === "domain_names" || key === "geo_countries" || key === "allowed_sources" || key === "waf_disabled_categories") decoded = JSON.parse(z.string().parse(value)) as unknown;
    return [key.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase()), decoded];
  }));
}
export function createHostModelRepository(db: DatabaseConnection, renderContext: () => HostModel["crowdsec"] = disabledContext): HostModelRepository {
  const setting = (key: string): unknown => {
    const row = db.query<{ value: string }>("SELECT value FROM settings WHERE key = ?", [key])[0];
    if (!row) throw new Error(`Missing setting: ${key}`);
    return JSON.parse(row.value) as unknown;
  };
  const repository: HostModelRepository = {
    listEnabledProxyHosts() {
      return db.query("SELECT * FROM proxy_hosts WHERE enabled = 1 ORDER BY id").map((row) => {
        const locations = db.query("SELECT * FROM proxy_host_locations WHERE proxy_host_id = ? ORDER BY position, id", [z.number().parse(row.id)])
          .map((location) => LocationSchema.parse(camelRow(location)));
        return ProxyHostSchema.parse({ ...camelRow(row), locations });
      });
    },
    listEnabledRedirectionHosts: () => db.query("SELECT * FROM redirection_hosts WHERE enabled = 1 ORDER BY id").map((row) => RedirectionHostSchema.parse(camelRow(row))),
    listEnabledDeadHosts: () => db.query("SELECT * FROM dead_hosts WHERE enabled = 1 ORDER BY id").map((row) => DeadHostSchema.parse(camelRow(row))),
    listEnabledStreams: () => db.query("SELECT * FROM streams WHERE enabled = 1 ORDER BY id").map((row) => StreamSchema.parse(camelRow(row))),
    listAccessLists() {
      return db.query("SELECT * FROM access_lists ORDER BY id").map((row) => {
        const id = z.number().parse(row.id);
        const auth = db.query("SELECT username, password_hash FROM access_list_auth WHERE access_list_id = ? ORDER BY id", [id]).map(camelRow);
        const clients = db.query("SELECT address, directive FROM access_list_clients WHERE access_list_id = ? ORDER BY id", [id]);
        return AccessListModelSchema.parse({ ...camelRow(row), auth, clients });
      });
    },
    defaultSite: () => DefaultSiteSettingSchema.parse(setting("nginx.default_site")),
    publicHttpsPort: () => Port.parse(setting("nginx.public_https_port")),
    load: () => ({ proxyHosts: repository.listEnabledProxyHosts(), redirectionHosts: repository.listEnabledRedirectionHosts(),
      deadHosts: repository.listEnabledDeadHosts(), streams: repository.listEnabledStreams(), accessLists: repository.listAccessLists(),
      defaultSite: repository.defaultSite(), publicHttpsPort: repository.publicHttpsPort(),
      certificates: db.query("SELECT * FROM certificates ORDER BY id").map((row) => CertificateSchema.parse(camelRow(row))),
      settings: { security: readSecuritySettings(db), logs: readLogsSettings(db) }, crowdsec: renderContext() }),
  };
  return repository;
}
