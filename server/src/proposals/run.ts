import { DeadHostInputSchema, ProposalChangeSchema, ProposalFieldNameSchema, ProposalValueSchema, ProxyHostInputSchema, RedirectionHostInputSchema,
  StreamInputSchema, ProposalHostKindSchema, IdSchema, mcpProposalNote, z } from "@npc/shared";
import type { DeadHost, ProposalChange, ProposalField, ProposalFieldName, ProposalOperation, ProposalRisk, ProposalValue, ProxyHost, RedirectionHost, Settings, SettingsPatch, Stream } from "@npc/shared";
import type { AuditService, Principal } from "../auth";
import type { createCertificatesArea } from "../certs";
import { CertificateError } from "../certs";
import type { HostsServices, WriteMeta } from "../hosts/service";
import { ApiError } from "../hosts/http";
import type { SecurityArea } from "../security/area";
import { settingsAudit } from "../settings";
import type { createSettingsStore } from "../settings";
import { collectRisks, exclusionRisk, hostFieldRisks, newHostBaseline, settingRisk } from "./risks";
import type { HostValues, LocationValues, SettingValues } from "./risks";

export type HostKind = z.infer<typeof ProposalHostKindSchema>;
export const CreatedHostSchema = z.strictObject({ operation: z.number().int().positive(), kind: ProposalHostKindSchema, id: IdSchema });
export type CreatedHost = z.infer<typeof CreatedHostSchema>;
export type CertificateOperation = Extract<ProposalOperation, { type: "request_certificate" }>;
export interface RunnerServices {
  hosts: HostsServices; certificates: Pick<ReturnType<typeof createCertificatesArea>, "service" | "dns">;
  settings: ReturnType<typeof createSettingsStore>; exclusions: Pick<SecurityArea["exclusions"], "list" | "write">; audit: AuditService;
}
export interface RunInput {
  proposalId: number; operations: readonly ProposalOperation[]; actor: Principal; meta: WriteMeta; issued?: ReadonlyMap<number, number>;
}
export interface RunResult { changes: ProposalChange[]; created: CreatedHost[]; sections: string[]; streams: boolean; writes: boolean }

export class OperationRejected extends Error {
  constructor(readonly operation: number, readonly type: ProposalOperation["type"], readonly reason: string, readonly unchanged = false) {
    super(`Operation ${operation} (${type}) was refused: ${reason}`);
  }
}
export function describeIssues(error: z.ZodError): string {
  return error.issues.slice(0, 5).map((issue) => `${issue.path.map((part) => String(part).slice(0, 100)).join(".") || "input"}: ${issue.message.slice(0, 300)}`).join("; ");
}
class NothingToChange extends ApiError { constructor() { super(400, "validation", "It changes nothing"); } }
const rejected = (message: string) => new ApiError(400, "validation", message);
const field = (name: ProposalFieldName, before: unknown, after: unknown, risk: ProposalRisk | null = null): ProposalField =>
  ({ name, before: ProposalValueSchema.parse(before), after: ProposalValueSchema.parse(after), risk });
const valueOf = (value: object, key: string): unknown => Reflect.get(value, key);
const equal = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

const LocationsSchema = z.array(z.object({ path: z.string(), forwardScheme: z.string(), forwardHost: z.string(), forwardPort: z.number() }));
const withAdvancedConfig = (locations: unknown, kept: ReadonlyMap<string, string>): LocationValues[] => LocationsSchema.parse(locations).map((location) => ({ ...location, advancedConfig: kept.get(location.path) ?? "" }));

type AnyHost = ProxyHost | RedirectionHost | DeadHost | Stream;
const defined = <T extends object>(value: T) => Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined));
const always: ReadonlySet<ProposalFieldName> = new Set<ProposalFieldName>(["domainNames", "forwardScheme", "forwardHost", "forwardPort", "forwardDomainName", "forwardHttpCode",
  "certificateId", "sslForced", "wafMode", "enabled", "incomingPort", "forwardingHost", "forwardingPort", "tcpForwarding", "udpForwarding"]);
const neutral = { ...newHostBaseline, preservePath: false, http3: false, hstsEnabled: false, hstsSubdomains: false, hstsPreload: false,
  allowWebsocketUpgrade: false, cachingEnabled: false, accessListId: null, geoMode: "off", geoCountries: [], locations: [], allowedSources: [], healthCheck: false, healthCheckPath: "/" };
const identifying: Readonly<Record<HostKind, readonly ProposalFieldName[]>> = {
  proxy: ["domainNames", "forwardScheme", "forwardHost", "forwardPort", "enabled"], redirection: ["domainNames", "forwardScheme", "forwardDomainName", "enabled"],
  dead: ["domainNames", "enabled"], stream: ["incomingPort", "forwardingHost", "forwardingPort", "tcpForwarding", "udpForwarding", "enabled"],
};
const recordFields: ReadonlySet<string> = new Set(["id", "ownerUserId", "createdAt", "updatedAt"]);
const plainHost = { hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true };
const newHost: ReadonlyMap<HostKind, object> = new Map<HostKind, object>([
  ["proxy", { ...plainHost, wafMode: "detect", allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false, accessListId: null, locations: [] }],
  ["redirection", { ...plainHost, wafMode: "detect", forwardScheme: "auto", forwardHttpCode: 301, preservePath: true, blockExploits: false }],
  ["dead", { ...plainHost, wafMode: "detect" }],
  ["stream", { tcpForwarding: true, udpForwarding: false, enabled: true }],
]);
const settingFields = [
  ["paranoiaLevel", (value: SettingValues) => value.paranoiaLevel], ["appsecFailureAction", (value: SettingValues) => value.appsecFailureAction],
  ["appsecBodyLimitBytes", (value: SettingValues) => value.appsecBodyLimitBytes], ["logEnabled", (value: SettingValues) => value.logs.enabled],
  ["logRetentionDays", (value: SettingValues) => value.logs.retentionDays], ["logMaxTotalMiB", (value: SettingValues) => value.logs.maxTotalMiB],
  ["autoUpdateHubRules", (value: SettingValues) => value.autoApply.hubRules], ["autoUpdateGeoip", (value: SettingValues) => value.autoApply.geoip],
  ["autoUpdateCloudflare", (value: SettingValues) => value.autoApply.cloudflare], ["autoUpdateIpsRules", (value: SettingValues) => value.autoApply.ipsRules],
] as const;

export function certificateRequest(operation: CertificateOperation) {
  return { provider: "acme" as const, challenge: operation.challenge, domainNames: operation.domainNames, name: operation.domainNames[0]!.slice(0, 100),
    ...(operation.dnsCredentialId === undefined ? {} : { dnsCredentialId: operation.dnsCredentialId }), ...(operation.keyType === undefined ? {} : { keyType: operation.keyType }) };
}
function covers(names: readonly string[], domain: string): boolean {
  return names.some((name) => name === domain || (name.startsWith("*.") && !domain.startsWith("*.") && domain.slice(domain.indexOf(".")) === name.slice(1)));
}
export const hostName = (host: AnyHost): string => "incomingPort" in host ? `:${host.incomingPort}` : host.domainNames[0]!;
export const hasAdvancedConfig = (host: AnyHost): boolean => ("advancedConfig" in host && host.advancedConfig !== "") ||
  ("locations" in host && host.locations.some((location) => location.advancedConfig !== ""));

export function createRunner(services: RunnerServices) {
  const { hosts, certificates, settings, exclusions, audit } = services;
  return (input: RunInput): RunResult => {
    const { actor, meta } = input, requested = new Map<number, number>(), created: CreatedHost[] = [], sections = new Set<string>(), unbanned = new Set<string>();
    let streams = false, writes = false;

    const get = (kind: HostKind, id: number): AnyHost => {
      switch (kind) {
        case "proxy": return hosts.proxy.get(id, actor);
        case "redirection": return hosts.redirection.get(id, actor);
        case "dead": return hosts.dead.get(id, actor);
        case "stream": return hosts.streams.get(id, actor);
      }
    };
    const save = (kind: HostKind, value: object, id?: number): AnyHost => {
      switch (kind) {
        case "proxy": return hosts.proxy.write.save(ProxyHostInputSchema.parse(value), actor, meta, id);
        case "redirection": return hosts.redirection.write.save(RedirectionHostInputSchema.parse(value), actor, meta, id);
        case "dead": return hosts.dead.write.save(DeadHostInputSchema.parse(value), actor, meta, id);
        case "stream": return hosts.streams.write.save(StreamInputSchema.parse(value), actor, meta, id);
      }
    };
    const writer = (kind: HostKind) => kind === "proxy" ? hosts.proxy.write : kind === "redirection" ? hosts.redirection.write : kind === "dead" ? hosts.dead.write : hosts.streams.write;
    const certificate = (value: number | { operation: number } | null | undefined): number | null => {
      if (value === null || value === undefined) return null;
      if (typeof value === "number") return value;
      const id = requested.get(value.operation);
      if (id === undefined) throw rejected(`Operation ${value.operation} is not an earlier request_certificate operation`);
      return id;
    };
    const show = (name: ProposalFieldName, value: unknown): ProposalValue => {
      if (name === "locations") return LocationsSchema.parse(value)
        .map((location) => `${location.path} → ${location.forwardScheme}://${location.forwardHost.includes(":") ? `[${location.forwardHost}]` : location.forwardHost}:${location.forwardPort}`);
      if (value !== null && name === "certificateId") {
        const id = IdSchema.parse(value), operation = [...requested].find(([, item]) => item === id)?.[0];
        return operation === undefined ? { id, name: certificates.service.get(id, actor).name } : { operation };
      }
      if (value !== null && name === "accessListId") { const list = hosts.accessLists.get(IdSchema.parse(value), actor); return { id: list.id, name: list.name }; }
      return ProposalValueSchema.parse(value);
    };
    const shown = (host: AnyHost) => ProposalFieldNameSchema.options.filter((name) => name in host);

    const checkCertificate = (before: AnyHost | null, after: AnyHost) => {
      if (!("certificateId" in after) || after.certificateId === null) return;
      const same = before !== null && "certificateId" in before && before.certificateId === after.certificateId;
      if (same && equal(before.domainNames, after.domainNames)) return;
      const item = certificates.service.get(after.certificateId, actor);
      const pending = item.status === "pending" && item.fingerprintSha256 === null && [...requested.values()].includes(item.id);
      if (!same && item.status !== "issued" && !pending) throw rejected(`Certificate ${item.id} is not issued (status: ${item.status})`);
      const missing = after.domainNames.filter((name) => !covers(item.domainNames, name));
      if (missing.length) throw rejected(`The certificate does not cover ${missing.slice(0, 5).join(", ")}`);
    };
    const checkDomains = (before: AnyHost | null, after: AnyHost, kind: HostKind) => {
      if (!("domainNames" in after) || !after.enabled) return;
      if (before?.enabled && "domainNames" in before && equal(before.domainNames, after.domainNames)) return;
      const admin = settings.read().security.adminHost;
      if (admin.enabled && admin.domainName !== null && after.domainNames.includes(admin.domainName)) throw rejected(`${admin.domainName} is the admin host's domain`);
      const other = hosts.enabledNameOwner(after.domainNames, { kind, id: after.id });
      if (other) throw rejected(`${other.domain} is already used by enabled ${other.kind} host ${other.id}`);
    };
    const checkRequirements = (before: AnyHost | null, after: AnyHost) => {
      if ("sslForced" in after && after.certificateId === null && [after.sslForced, after.http3, after.hstsEnabled].includes(true)) {
        const same = before !== null && "sslForced" in before && before.certificateId === null && before.sslForced === after.sslForced && before.http3 === after.http3 && before.hstsEnabled === after.hstsEnabled;
        if (!same) throw rejected("sslForced, http3 and hstsEnabled need a certificate; without one they must be false");
      }
      if ("wafRemediation" in after && after.wafRemediation === "captcha" && !(before !== null && "wafRemediation" in before && before.wafRemediation === "captcha") && settings.read().security.captcha === null) {
        throw rejected("The administrator has not set up the captcha, so wafRemediation must be ban");
      }
    };
    const verify = (kind: HostKind, before: AnyHost | null, after: AnyHost) => { checkRequirements(before, after); checkCertificate(before, after); checkDomains(before, after, kind); };

    const create = (kind: HostKind, operation: number, value: object) => {
      const certificateId = certificate(z.object({ certificateId: z.union([z.number(), z.object({ operation: z.number() }), z.null()]).optional() }).parse(value).certificateId);
      const after = save(kind, { ...newHost.get(kind), ...(kind === "stream" ? {} : { sslForced: certificateId !== null, http3: certificateId !== null }), ...defined(value),
        ...(kind === "stream" ? {} : { certificateId }), ...(kind === "proxy" ? { locations: withAdvancedConfig(valueOf(value, "locations") ?? [], new Map()) } : {}) });
      verify(kind, null, after);
      created.push({ operation, kind, id: after.id });
      const strictness = settings.read().security.paranoiaLevel, risks: ProposalRisk[] = [];
      const fields = shown(after).filter((name) => always.has(name) || !equal(valueOf(after, name), valueOf(neutral, name))).map((name) => {
        const found = name in newHostBaseline && !equal(valueOf(newHostBaseline, name), valueOf(after, name)) ? hostFieldRisks(name, newHostBaseline, after satisfies HostValues, strictness) : [];
        risks.push(...found);
        return field(name, null, show(name, valueOf(after, name)), found[0] ?? null);
      });
      return { subject: { kind, id: null, name: hostName(after) }, fields, risks, keepsAdvancedConfig: false };
    };
    const compare = (kind: HostKind, before: AnyHost, after: AnyHost) => {
      const strictness = settings.read().security.paranoiaLevel, risks: ProposalRisk[] = [];
      const comparable = (name: ProposalFieldName, host: AnyHost) => name === "locations" ? show(name, valueOf(host, name)) : valueOf(host, name);
      const fields = shown(after).filter((name) => !equal(comparable(name, before), comparable(name, after))).map((name) => {
        const found = hostFieldRisks(name, before satisfies HostValues, after satisfies HostValues, strictness);
        risks.push(...found);
        return field(name, show(name, valueOf(before, name)), show(name, valueOf(after, name)), found[0] ?? null);
      });
      if (!fields.length) throw new NothingToChange();
      return { subject: { kind, id: before.id, name: hostName(before) }, fields, risks, keepsAdvancedConfig: hasAdvancedConfig(after) };
    };
    const update = (kind: HostKind, id: number, value: object) => {
      const before = get(kind, id);
      const next = { ...Object.fromEntries(Object.entries(before).filter(([name]) => !recordFields.has(name))), ...defined(value) };
      const reference = z.object({ certificateId: z.union([z.number(), z.object({ operation: z.number() }), z.null()]).optional() }).parse(value).certificateId;
      if (reference !== undefined) Reflect.set(next, "certificateId", certificate(reference));
      if ("locations" in before) {
        const kept = new Map(before.locations.map((location) => [location.path, location.advancedConfig]));
        Reflect.set(next, "locations", withAdvancedConfig(valueOf(next, "locations"), kept));
      }
      if ("customCsp" in before && before.customCsp !== "" && valueOf(next, "headerPreset") !== "custom") throw rejected("The host has its own content security policy; the administrator changes its header preset in the web UI");
      const after = save(kind, next, id);
      verify(kind, before, after);
      return compare(kind, before, after);
    };
    const settingValues = (value: Settings): SettingValues => ({ ...value.security, logs: value.logs, autoApply: value.updates.autoApply });
    const changeSettings = (value: Extract<ProposalOperation, { type: "update_settings" }>["settings"]) => {
      const current = settings.read();
      const patch: SettingsPatch = { ...(value.security ? { security: defined(value.security) } : {}), ...(value.accessLog ? { logs: defined(value.accessLog) } : {}),
        ...(value.autoUpdate ? { updates: { autoApply: { ...current.updates.autoApply, ...defined(value.autoUpdate) } } } : {}) };
      const result = settings.write(patch, settingsAudit(audit, patch, actor, meta));
      for (const section of result.sections) sections.add(section);
      const before = settingValues(current), after = settingValues(result.item);
      const fields = settingFields.filter(([, read]) => read(before) !== read(after)).map(([name, read]) => field(name, read(before), read(after), settingRisk(name, before, after)));
      if (!fields.length) throw new NothingToChange();
      return { subject: { kind: "settings" as const, id: null, name: "settings" }, fields, risks: fields.map((item) => item.risk), keepsAdvancedConfig: false };
    };
    const exclusionFields = (exclusion: { kind: "rule_id" | "rule_name" | "path"; value: string } | { kind: "target"; ruleId: string | null; target: string }) => exclusion.kind === "target"
      ? [["ruleId", exclusion.ruleId], ["target", exclusion.target]] as const
      : [[exclusion.kind === "rule_id" ? "ruleId" : exclusion.kind === "rule_name" ? "ruleName" : "path", exclusion.value]] as const;

    const perform = (operation: ProposalOperation, number: number) => {
      switch (operation.type) {
        case "create_proxy_host": return create("proxy", number, operation.host);
        case "create_redirection_host": return create("redirection", number, operation.host);
        case "create_dead_host": return create("dead", number, operation.host);
        case "create_stream": return create("stream", number, operation.host);
        case "update_proxy_host": return update("proxy", operation.id, operation.changes);
        case "update_redirection_host": return update("redirection", operation.id, operation.changes);
        case "update_dead_host": return update("dead", operation.id, operation.changes);
        case "update_stream": return update("stream", operation.id, operation.changes);
        case "set_host_enabled": {
          const before = get(operation.kind, operation.id);
          if (before.enabled === operation.enabled) throw new NothingToChange();
          const after: AnyHost = writer(operation.kind).setEnabled(operation.id, operation.enabled, actor, meta);
          verify(operation.kind, before, after);
          return compare(operation.kind, before, after);
        }
        case "delete_host": {
          const before: AnyHost = writer(operation.kind).remove(operation.id, actor, meta);
          return { subject: { kind: operation.kind, id: before.id, name: hostName(before) }, risks: ["deletes" as const], keepsAdvancedConfig: false,
            fields: identifying[operation.kind].map((name) => field(name, show(name, valueOf(before, name)), null)) };
        }
        case "add_waf_exclusion": {
          const host = hosts.proxy.get(operation.proxyHostId, actor), risk = exclusionRisk(operation.exclusion);
          const note = mcpProposalNote(input.proposalId, settings.read().general.language);
          const item = exclusions.write.create(host.id, { ...operation.exclusion, note }, actor, meta);
          return { subject: { kind: "proxy" as const, id: host.id, name: hostName(host) }, risks: [risk], keepsAdvancedConfig: false,
            fields: exclusionFields(item).map(([name, value], index, all) => field(name, null, value, index === all.length - 1 ? risk : null)) };
        }
        case "remove_waf_exclusion": {
          const host = hosts.proxy.get(operation.proxyHostId, actor), item = exclusions.write.remove(host.id, operation.exclusionId, actor, meta);
          return { subject: { kind: "proxy" as const, id: host.id, name: hostName(host) }, risks: [], keepsAdvancedConfig: false,
            fields: exclusionFields(item).map(([name, value]) => field(name, value, null)) };
        }
        case "update_settings": return changeSettings(operation.settings);
        case "unban":
          if (unbanned.has(operation.address)) throw rejected("An earlier operation already lifts this ban");
          unbanned.add(operation.address);
          return { subject: { kind: "address" as const, id: null, name: operation.address }, risks: ["ban_lifted" as const], keepsAdvancedConfig: false,
            fields: [field("address", operation.address, null, "ban_lifted")] };
        case "request_certificate": {
          const issued = input.issued?.get(number);
          const item = issued === undefined ? certificates.service.insertPending(certificateRequest(operation), actor) : certificates.service.get(issued, actor);
          requested.set(number, item.id);
          return { subject: { kind: "certificate" as const, id: null, name: item.name }, risks: [], keepsAdvancedConfig: false, fields: [
            field("domainNames", null, item.domainNames), field("challenge", null, item.challenge),
            ...(item.dnsCredentialId === null ? [] : [field("dnsCredentialId", null, { id: item.dnsCredentialId, name: certificates.dns.get(item.dnsCredentialId, actor).name })]),
            field("keyType", null, item.keyType)] };
        }
      }
    };
    const changes = input.operations.map((operation, index) => {
      const number = index + 1;
      try {
        const change = perform(operation, number);
        if (operation.type !== "unban" && operation.type !== "request_certificate") writes = true;
        if (change.subject.kind === "stream") streams = true;
        return ProposalChangeSchema.parse({ operation: number, type: operation.type, ...change, risks: collectRisks(change.risks) });
      } catch (error) {
        if (error instanceof ApiError || error instanceof CertificateError) throw new OperationRejected(number, operation.type, error.message, error instanceof NothingToChange);
        if (error instanceof z.ZodError) throw new OperationRejected(number, operation.type, describeIssues(error));
        throw error;
      }
    });
    return { changes, created, sections: [...sections], streams, writes };
  };
}
export type Runner = ReturnType<typeof createRunner>;
