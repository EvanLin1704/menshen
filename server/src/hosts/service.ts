import { createHash } from "node:crypto";
import { AccessListInputSchema, AccessListSchema, DeadHostInputSchema, DeadHostSchema, DomainName, DomainNames, IdSchema,
  LocationSchema, PageQuerySchema, ProxyHostInputSchema, ProxyHostSchema, RedirectionHostInputSchema,
  RedirectionHostSchema, StreamInputSchema, StreamSchema, CertificateKindSchema, AdminHostSchema, z } from "@npc/shared";
import type { Page, PageQuery } from "@npc/shared";
import type { DatabaseConnection, SqlValue } from "../adapters/sqlite";
import type { AuditService, Principal } from "../auth";
import { PrincipalSchema, transaction } from "../auth";
import type { CertificateLookup, CertificateUsage } from "../certs";
import type { ConfigEngine } from "../nginx/engine";
import { camelRow } from "../nginx/model";
import { hashPassword } from "../nginx/htpasswd";
import { ApiError, engineActor } from "./http";

type Resource = { id: number; ownerUserId: number; createdAt: string; updatedAt: string };
type Table = "proxy_hosts" | "redirection_hosts" | "dead_hosts" | "streams" | "access_lists";
interface Spec<T extends Resource, I extends object> {
  table: Table; input: z.ZodType<I>; output: z.ZodType<T>; fields: readonly string[];
}
interface Dependencies {
  db: DatabaseConnection; engine: ConfigEngine; certificates: CertificateLookup; audit: AuditService; now: () => Date;
}
export interface WriteMeta { ip?: string; requestId?: string }
export interface MutationContext extends WriteMeta {
  actor: Principal;
  reauthorize: () => Promise<Principal>;
}
type PasswordHash = { username: string; passwordHash?: string; index: number };
const snake = (key: string) => key.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
const valueOf = (value: object, key: string): unknown => Reflect.get(value, key);
const sqlValue = (value: unknown): SqlValue => {
  if (typeof value === "boolean") return Number(value);
  if (Array.isArray(value)) return JSON.stringify(value);
  return z.union([z.string(), z.number(), z.null()]).parse(value);
};
function safeDiff(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(safeDiff);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key,
    key === "advancedConfig" ? { sha256: createHash("sha256").update(z.string().parse(item)).digest("hex"), bytes: Buffer.byteLength(z.string().parse(item)) }
      : /password|secret|token|authorization|cookie|otp|key/i.test(key) ? "[REDACTED]" : safeDiff(item)]));
}
function authorize(actor: Principal, write = false, owner?: number): Principal {
  const principal = PrincipalSchema.parse(actor);
  if ((write && principal.role === "viewer") || (owner !== undefined && principal.role !== "admin" && principal.userId !== owner) ||
    (principal.kind === "api_token" && !principal.tokenScopes?.includes(write ? "write" : "read"))) throw new ApiError(403, "forbidden", "Forbidden");
  return principal;
}
function snippets(value: object): string[] {
  const own = valueOf(value, "advancedConfig");
  const locations = valueOf(value, "locations");
  return [...(typeof own === "string" ? [own] : []), ...(Array.isArray(locations) ? locations.map((item: unknown) =>
    z.object({ advancedConfig: z.string() }).parse(item).advancedConfig) : [])];
}
function guardAdvanced(actor: Principal, input: object, previous?: object): void {
  if (actor.role !== "admin" && (snippets(input).some((value) => value.length > 0) ||
    (previous && snippets(previous).some((value) => value.length > 0)))) throw new ApiError(403, "forbidden", "Advanced configuration requires admin");
}

export function createCertificateUsage(db: DatabaseConnection): CertificateUsage {
  return { isInUse(id) {
    IdSchema.parse(id);
    const used = db.query(`SELECT id FROM proxy_hosts WHERE certificate_id = ? OR client_ca_certificate_id = ? UNION ALL
      SELECT id FROM redirection_hosts WHERE certificate_id = ? UNION ALL
      SELECT id FROM dead_hosts WHERE certificate_id = ? LIMIT 1`, [id, id, id, id]).length > 0;
    const row = z.object({ value: z.string() }).parse(db.query("SELECT value FROM settings WHERE key = 'security.admin_host'")[0]);
    const admin = AdminHostSchema.parse(JSON.parse(row.value) as unknown);
    return used || admin.certificateId === id || admin.clientCaCertificateId === id;
  } };
}

function resourceService<T extends Resource, I extends object>(spec: Spec<T, I>, deps: Dependencies) {
  const { db } = deps;
  const get = (id: number): T => {
    IdSchema.parse(id);
    const row = db.query(`SELECT * FROM ${spec.table} WHERE id = ?`, [id])[0];
    if (!row) throw new ApiError(404, "not_found", "Resource not found");
    const extra = spec.table === "proxy_hosts" ? { locations: db.query("SELECT * FROM proxy_host_locations WHERE proxy_host_id = ? ORDER BY position, id", [id])
      .map((row) => LocationSchema.parse(camelRow(row))) } : spec.table === "access_lists" ? {
      auth: db.query("SELECT username FROM access_list_auth WHERE access_list_id = ? ORDER BY id", [id]),
      clients: db.query("SELECT address, directive FROM access_list_clients WHERE access_list_id = ? ORDER BY id", [id]),
    } : {};
    return spec.output.parse({ ...camelRow(row), ...extra });
  };
  const references = (input: I, id?: number) => {
    const certificate = valueOf(input, "certificateId");
    if (typeof certificate === "number" && !deps.certificates.exists(certificate)) throw new ApiError(400, "validation", "Certificate does not exist", [{ path: ["certificateId"], message: "Unknown certificate" }]);
    if (typeof certificate === "number") {
      const row = db.query("SELECT kind FROM certificates WHERE id = ?", [certificate])[0];
      if (z.object({ kind: CertificateKindSchema }).parse(row).kind !== "server") throw new ApiError(400, "validation", "TLS requires a server certificate");
    }
    if (["proxy_hosts", "redirection_hosts", "dead_hosts"].includes(spec.table)) {
      if (valueOf(input, "geoMode") !== "off" && z.array(z.string()).parse(valueOf(input, "geoCountries")).length === 0) {
        throw new ApiError(400, "validation", "Geo mode requires at least one country");
      }
      if (valueOf(input, "headerPreset") !== "custom" && valueOf(input, "customCsp") !== "") {
        throw new ApiError(400, "validation", "Custom CSP requires the custom header preset");
      }
    }
    if (spec.table === "proxy_hosts") {
      const proxy = ProxyHostInputSchema.parse(input);
      if (proxy.forwardAuthUrl !== null && !["http:", "https:"].includes(new URL(proxy.forwardAuthUrl).protocol)) {
        throw new ApiError(400, "validation", "Forward auth requires an HTTP or HTTPS URL");
      }
      if (proxy.proxyProtocolOut) throw new ApiError(400, "validation", "PROXY protocol to upstreams is not available for HTTP hosts", [{ path: ["proxyProtocolOut"], message: "Unsupported for HTTP upstreams; nginx supports it for streams only" }]);
      if (proxy.clientCaCertificateId !== null) {
        const ca = z.object({ kind: CertificateKindSchema }).safeParse(db.query("SELECT kind FROM certificates WHERE id = ?", [proxy.clientCaCertificateId])[0]);
        if (!ca.success || ca.data.kind !== "client_ca") throw new ApiError(400, "validation", "Client authentication requires a client CA certificate");
      }
    }
    const list = valueOf(input, "accessListId");
    if (typeof list === "number" && !db.query("SELECT id FROM access_lists WHERE id = ?", [list]).length) throw new ApiError(400, "validation", "Access list does not exist", [{ path: ["accessListId"], message: "Unknown access list" }]);
    if (spec.table === "streams") {
      const stream = StreamInputSchema.parse(input);
      if (db.query(`SELECT id FROM streams WHERE incoming_port = ? AND id != ? AND
        ((tcp_forwarding = 1 AND ? = 1) OR (udp_forwarding = 1 AND ? = 1)) LIMIT 1`,
      [stream.incomingPort, id ?? 0, Number(stream.tcpForwarding), Number(stream.udpForwarding)]).length) throw new ApiError(409, "conflict", "Incoming port already used by this protocol");
    }
  };
  const record = (meta: WriteMeta, actor: Principal, action: string, id: number, before: T | null, after: T | null) => {
    deps.audit.record({ actor, action: `${spec.table}.${action}`, objectType: spec.table, objectId: id,
      summary: `Resource ${action}`, diff: safeDiff({ before, after }),
      ...(meta.ip === undefined ? {} : { ip: meta.ip }), ...(meta.requestId === undefined ? {} : { requestId: meta.requestId }) });
  };
  const apply = async (actor: Principal, action: string, item: T | null) => ({ item, apply: await deps.engine.apply(`${spec.table}.${action}`, engineActor(actor)) });
  const write = {
    save(data: I, actor: Principal, meta: WriteMeta, id?: number, hashes: readonly PasswordHash[] = []): T {
      authorize(actor, true);
      const before = id === undefined ? null : get(id);
      if (before) authorize(actor, true, before.ownerUserId);
      else if (actor.userId === undefined) throw new ApiError(403, "forbidden", "Creation requires a user identity");
      guardAdvanced(actor, data, before ?? undefined);
      references(data, id);
      const values = spec.fields.map((field) => sqlValue(valueOf(data, field)));
      const time = deps.now().toISOString();
      const savedId = id ?? IdSchema.parse(db.query(`INSERT INTO ${spec.table} (${spec.fields.map(snake).join(",")}, owner_user_id, created_at, updated_at)
        VALUES (${spec.fields.map(() => "?").join(",")}, ?, ?, ?) RETURNING id`, [...values, actor.userId ?? null, time, time])[0]?.id);
      if (id !== undefined) db.execute(`UPDATE ${spec.table} SET ${spec.fields.map((field) => `${snake(field)} = ?`).join(",")}, updated_at = ? WHERE id = ?`, [...values, time, id]);
      if (spec.table === "proxy_hosts") {
        db.execute("DELETE FROM proxy_host_locations WHERE proxy_host_id = ?", [savedId]);
        for (const [position, location] of ProxyHostInputSchema.parse(data).locations.entries()) db.execute(`INSERT INTO proxy_host_locations
          (proxy_host_id,position,path,forward_scheme,forward_host,forward_port,advanced_config) VALUES (?,?,?,?,?,?,?)`,
        [savedId, position, location.path, location.forwardScheme, location.forwardHost, location.forwardPort, location.advancedConfig]);
      }
      if (spec.table === "access_lists") {
        const existing = new Map(id === undefined ? [] : db.query("SELECT username, password_hash FROM access_list_auth WHERE access_list_id = ?", [id])
          .map((row) => [z.string().parse(row.username), z.string().parse(row.password_hash)] as const));
        const resolved = hashes.map((entry) => {
          const passwordHash = entry.passwordHash ?? existing.get(entry.username);
          if (passwordHash === undefined) throw new ApiError(400, "validation", "A password is required for a new basic-auth username",
            [{ code: "custom", path: ["auth", entry.index, "password"], message: "Required for a new username" }]);
          return { username: entry.username, passwordHash };
        });
        db.execute("DELETE FROM access_list_auth WHERE access_list_id = ?", [savedId]);
        db.execute("DELETE FROM access_list_clients WHERE access_list_id = ?", [savedId]);
        for (const hash of resolved) db.execute("INSERT INTO access_list_auth(access_list_id,username,password_hash) VALUES (?,?,?)", [savedId, hash.username, hash.passwordHash]);
        for (const client of AccessListInputSchema.parse(data).clients) db.execute("INSERT INTO access_list_clients(access_list_id,address,directive) VALUES (?,?,?)", [savedId, client.address, client.directive]);
      }
      const after = get(savedId);
      record(meta, actor, before ? "update" : "create", savedId, before, after);
      return after;
    },
    remove(id: number, actor: Principal, meta: WriteMeta): T {
      const before = get(id); authorize(actor, true, before.ownerUserId);
      if (spec.table === "access_lists" && db.query("SELECT id FROM proxy_hosts WHERE access_list_id = ? LIMIT 1", [id]).length) throw new ApiError(409, "conflict", "Access list is in use by a proxy host");
      db.execute(`DELETE FROM ${spec.table} WHERE id = ?`, [id]);
      record(meta, actor, "delete", id, before, null);
      return before;
    },
    setEnabled(id: number, enabled: boolean, actor: Principal, meta: WriteMeta): T {
      const before = get(id); authorize(actor, true, before.ownerUserId);
      db.execute(`UPDATE ${spec.table} SET enabled = ?, updated_at = ? WHERE id = ?`, [Number(enabled), deps.now().toISOString(), id]);
      const after = get(id); record(meta, actor, enabled ? "enable" : "disable", id, before, after); return after;
    },
  };
  return {
    write,
    get(id: number, actor: Principal): T { authorize(actor); return get(id); },
    list(query: PageQuery, actor: Principal): Page<T> {
      authorize(actor);
      const page = PageQuerySchema.parse(query);
      const total = z.object({ total: z.number().int().nonnegative() }).parse(db.query(`SELECT count(*) AS total FROM ${spec.table}`)[0]).total;
      const items = db.query(`SELECT id FROM ${spec.table} ORDER BY id LIMIT ? OFFSET ?`, [page.perPage, (page.page - 1) * page.perPage])
        .map((row) => get(IdSchema.parse(row.id)));
      return { ...page, total, items };
    },
    async save(input: unknown, ctx: MutationContext, id?: number) {
      authorize(ctx.actor, true);
      const data = spec.input.parse(input);
      guardAdvanced(ctx.actor, data, id === undefined ? undefined : get(id));
      const hashes: PasswordHash[] = [];
      if (spec.table === "access_lists") {
        const list = AccessListInputSchema.parse(data);
        for (const [index, entry] of list.auth.entries()) {
          if (entry.password === undefined) { hashes.push({ username: entry.username, index }); continue; }
          if (entry.password.includes("\0") || Buffer.byteLength(entry.password, "utf8") > 72) throw new ApiError(400, "validation", "Invalid basic-auth password",
            [{ code: "custom", path: ["auth", index, "password"], message: "Use a NUL-free password of at most 72 UTF-8 bytes" }]);
          hashes.push({ username: entry.username, passwordHash: await hashPassword(entry.password), index });
        }
      }
      const actor = authorize(await ctx.reauthorize(), true);
      const item = transaction(db, () => write.save(data, actor, ctx, id, hashes));
      return apply(actor, id === undefined ? "create" : "update", item);
    },
    async remove(id: number, ctx: MutationContext) {
      const actor = authorize(await ctx.reauthorize(), true);
      transaction(db, () => write.remove(id, actor, ctx));
      return apply(actor, "delete", null);
    },
    async setEnabled(id: number, enabled: boolean, ctx: MutationContext) {
      if (spec.table === "access_lists") throw new ApiError(404, "not_found", "No enabled state for access lists");
      z.boolean().parse(enabled);
      const actor = authorize(await ctx.reauthorize(), true);
      const item = transaction(db, () => write.setEnabled(id, enabled, actor, ctx));
      return apply(actor, enabled ? "enable" : "disable", item);
    },
  };
}
const tls = ["certificateId", "sslForced", "http3", "hstsEnabled", "hstsSubdomains"];
const security = ["wafMode", "headerPreset", "customCsp", "hstsPreload", "geoMode", "geoCountries"];
const proxySecurity = [...security, "wafRemediation", "wafBodyInspection", "rateLimitPreset", "forwardAuthUrl", "clientCaCertificateId", "proxyProtocolOut",
  "wafParanoiaLevel", "wafDisabledCategories", "wafAnomalyThreshold"];
export type HostReference = { kind: "proxy" | "redirection" | "dead"; id: number; enabled: boolean };
const namedHosts = (db: DatabaseConnection) => db.query(`SELECT id, domain_names, enabled, 'proxy' AS kind FROM proxy_hosts
  UNION ALL SELECT id, domain_names, enabled, 'redirection' AS kind FROM redirection_hosts
  UNION ALL SELECT id, domain_names, enabled, 'dead' AS kind FROM dead_hosts`).map((row) => ({
  kind: z.enum(["proxy", "redirection", "dead"]).parse(row.kind), id: IdSchema.parse(row.id), enabled: row.enabled === 1,
  names: DomainNames.parse(JSON.parse(z.string().parse(row.domain_names)) as unknown) }));
function hostFinder(db: DatabaseConnection) {
  return (name: string, actor: Principal): HostReference | null => {
    authorize(actor);
    const domain = DomainName.parse(name), rows = namedHosts(db);
    const candidates = [domain];
    for (let dot = domain.indexOf("."); dot >= 0; dot = domain.indexOf(".", dot + 1)) candidates.push(`*${domain.slice(dot)}`);
    for (const enabled of [true, false]) for (const candidate of candidates) {
      const row = rows.find((row) => row.enabled === enabled && row.names.includes(candidate));
      if (row) return { kind: row.kind, id: row.id, enabled };
    }
    return null;
  };
}

export function createHostsServices(deps: Dependencies) {
  return {
    find: hostFinder(deps.db),
    enabledNameOwner(domains: readonly string[], except: { kind: string; id: number }): (HostReference & { domain: string }) | null {
      for (const row of namedHosts(deps.db)) {
        const domain = row.enabled && !(row.kind === except.kind && row.id === except.id) ? domains.find((name) => row.names.includes(name)) : undefined;
        if (domain !== undefined) return { kind: row.kind, id: row.id, enabled: true, domain };
      }
      return null;
    },
    proxy: resourceService({ table: "proxy_hosts", input: ProxyHostInputSchema, output: ProxyHostSchema,
      fields: ["domainNames", "forwardScheme", "forwardHost", "forwardPort", ...tls, ...proxySecurity, "allowWebsocketUpgrade", "blockExploits", "cachingEnabled", "accessListId", "advancedConfig", "enabled", "healthCheck", "healthCheckPath"] }, deps),
    redirection: resourceService({ table: "redirection_hosts", input: RedirectionHostInputSchema, output: RedirectionHostSchema,
      fields: ["domainNames", "forwardScheme", "forwardDomainName", "forwardHttpCode", "preservePath", ...tls, ...security, "blockExploits", "advancedConfig", "enabled"] }, deps),
    dead: resourceService({ table: "dead_hosts", input: DeadHostInputSchema, output: DeadHostSchema, fields: ["domainNames", ...tls, ...security, "advancedConfig", "enabled"] }, deps),
    streams: resourceService({ table: "streams", input: StreamInputSchema, output: StreamSchema,
      fields: ["incomingPort", "forwardingHost", "forwardingPort", "tcpForwarding", "udpForwarding", "enabled", "allowedSources", "crowdsecBans", "geoMode", "geoCountries", "healthCheck"] }, deps),
    accessLists: resourceService({ table: "access_lists", input: AccessListInputSchema, output: AccessListSchema, fields: ["name", "satisfyAny", "passAuth"] }, deps),
  };
}
export type HostsServices = ReturnType<typeof createHostsServices>;
