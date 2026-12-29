import { wafCategoryText, z } from "@npc/shared";
import type { AccessLogPage, HealthKind, HttpAccessEntry, Language, Page, PageQuery, Settings, StreamAccessEntry } from "@npc/shared";
import type { Principal } from "../auth";
import type { CertificateReader } from "../certs";
import type { HealthMonitor } from "../health/monitor";
import type { HostsServices } from "../hosts/service";
import type { IntelArea } from "../intel/area";
import type { createAccessLogReader } from "../logs/reader";
import type { ConfigEngine } from "../nginx/engine";
import type { NotifyArea } from "../notify/area";
import type { SecurityArea } from "../security/area";
import { APP_VERSION } from "../version";
import { DEFAULT_THRESHOLD, addressMatcher, describeRules, explainBlock, explainMissingHost } from "./explain";
import type { CrsIndex, ExplainHost } from "./explain";
import { redactReferer, redactText, redactUri, redactedPath } from "./redact";
import { EXPIRY_DAYS, daysLeft, reviewConfiguration } from "./review";
import type { ReviewHost } from "./review";
import * as schemas from "./schemas";
import type { HostSummary } from "./schemas";

export interface McpServices {
  hosts: HostsServices; certificates: CertificateReader; settings: { read(): Settings }; engine: Pick<ConfigEngine, "status">;
  security: Pick<SecurityArea, "alerts" | "decisions" | "exclusions" | "rules" | "crs" | "geoip" | "tuningApplied" | "status">;
  intel: Pick<IntelArea, "inventory" | "refresh" | "store">; notify: Pick<NotifyArea, "status">;
  accessLogs: ReturnType<typeof createAccessLogReader>; health: Pick<HealthMonitor, "status">; now: () => Date;
}
export interface Proposer { tokenId: number; tokenName: string; origin: string; ip?: string; requestId?: string }
export interface ToolContext { principal: Principal; proposer?: Proposer }
export interface AuditedHost { kind: string; id: number }
export class ToolFailure extends Error {}
type Result = { output: unknown; host?: AuditedHost | undefined };
interface ToolExtras { annotations?: { readOnlyHint: boolean; idempotentHint: boolean }; describeInvalid?: (error: z.ZodError) => string }
export interface McpTool extends ToolExtras {
  name: string; title: string; description: string; input: z.ZodType; output: z.ZodType; run(input: unknown, context: ToolContext): Promise<Result>;
}
type HttpKind = "proxy" | "redirection" | "dead";
type Kind = HttpKind | "stream";
type Located = { kind: HttpKind; id: number; enabled: boolean };
type Exclusion = z.input<typeof schemas.GetRuleOutputSchema>["excludedBy"][number];
type HostInput = string | { kind: Kind; id: number };

export function define<I extends z.ZodType, O extends z.ZodType>(tool: ToolExtras & { name: string; title: string; description: string; input: I; output: O;
  run(input: z.output<I>, context: ToolContext): Promise<{ output: z.input<O>; host?: AuditedHost | undefined }> }): McpTool {
  return { ...tool, run: (input, context) => tool.run(tool.input.parse(input), context) };
}
export function all<T>(list: (query: PageQuery) => Page<T>): T[] {
  const items: T[] = [];
  for (let page = 1; page <= 50; page++) {
    const result = list({ page, perPage: 200 });
    items.push(...result.items);
    if (!result.items.length || items.length >= result.total) break;
  }
  return items;
}
const isHttp = (entry: HttpAccessEntry | StreamAccessEntry): entry is HttpAccessEntry => "hostKind" in entry;
const httpItems = (page: AccessLogPage): HttpAccessEntry[] => page.kind === "http" ? page.items : [];
const missing = () => new ToolFailure("No such host.");

export function createTools(services: McpServices): McpTool[] {
  const { hosts, security, settings, accessLogs, now } = services;
  const language = (): Language => settings.read().general.language;
  const crsIndex = (): CrsIndex => { try { return new Map(security.crs.read().rules.map((rule) => [rule.id, rule])); } catch { return new Map(); } };
  const available = <T>(work: Promise<T>): Promise<T | null> => work.catch(() => null);
  const since = (minutes: number) => new Date(now().getTime() - minutes * 60000).toISOString();
  const locate = (ref: HostInput, principal: Principal): Located | null => {
    if (typeof ref === "string") return hosts.find(ref, principal);
    if (ref.kind === "stream") return null;
    try { return { kind: ref.kind, id: ref.id, enabled: record(ref.kind, ref.id, principal).enabled }; } catch { throw missing(); }
  };
  const record = (kind: HttpKind, id: number, principal: Principal) => kind === "proxy" ? hosts.proxy.get(id, principal) :
    kind === "redirection" ? hosts.redirection.get(id, principal) : hosts.dead.get(id, principal);
  const adminName = () => { const admin = settings.read().security.adminHost; return admin.enabled ? admin.domainName : null; };

  const health = (kind: HealthKind, host: { id: number; enabled: boolean; healthCheck: boolean }): HostSummary["health"] => {
    if (!host.enabled || !host.healthCheck) return null;
    const { state, since, checkedAt, error, httpStatus } = services.health.status().find((item) => item.kind === kind && item.id === host.id) ??
      { state: "pending" as const, since: null, checkedAt: null, error: null, httpStatus: null };
    return { state, since, checkedAt, error, httpStatus };
  };
  const summary = {
    proxy: (host: ReturnType<typeof hosts.proxy.get>): HostSummary => ({ kind: "proxy", id: host.id, domainNames: host.domainNames.slice(0, 10), listenPort: null, enabled: host.enabled,
      destination: `${host.forwardScheme}://${host.forwardHost}:${host.forwardPort}`, certificate: host.certificateId !== null, forceHttps: host.sslForced, wafMode: host.wafMode, health: health("proxy", host) }),
    redirection: (host: ReturnType<typeof hosts.redirection.get>): HostSummary => ({ kind: "redirection", id: host.id, domainNames: host.domainNames.slice(0, 10), listenPort: null, enabled: host.enabled,
      destination: `${host.forwardScheme}://${host.forwardDomainName}`, certificate: host.certificateId !== null, forceHttps: host.sslForced, wafMode: host.wafMode, health: null }),
    dead: (host: ReturnType<typeof hosts.dead.get>): HostSummary => ({ kind: "dead", id: host.id, domainNames: host.domainNames.slice(0, 10), listenPort: null, enabled: host.enabled,
      destination: null, certificate: host.certificateId !== null, forceHttps: host.sslForced, wafMode: host.wafMode, health: null }),
    stream: (host: ReturnType<typeof hosts.streams.get>): HostSummary => ({ kind: "stream", id: host.id, domainNames: [], listenPort: host.incomingPort, enabled: host.enabled,
      destination: `${host.forwardingHost}:${host.forwardingPort}`, certificate: false, forceHttps: false, wafMode: null, health: health("stream", host) }),
  };
  const lists = (principal: Principal) => ({ proxy: all((query) => hosts.proxy.list(query, principal)), redirection: all((query) => hosts.redirection.list(query, principal)),
    dead: all((query) => hosts.dead.list(query, principal)), stream: all((query) => hosts.streams.list(query, principal)) });
  const certificates = (principal: Principal) => all((query) => services.certificates.list(query, principal));

  const explainHost = (located: Located, principal: Principal): ExplainHost => {
    const host = record(located.kind, located.id, principal);
    const proxy = located.kind === "proxy" ? hosts.proxy.get(located.id, principal) : null;
    const list = proxy?.accessListId ? hosts.accessLists.get(proxy.accessListId, principal) : null, geoip = security.geoip.status();
    return { kind: located.kind, id: located.id, name: host.domainNames[0]!, rateLimit: proxy?.rateLimitPreset ?? null,
      country: geoip.enabled && geoip.available && host.geoMode !== "off" ? { mode: host.geoMode, countries: host.geoCountries } : null,
      accessList: list ? { basicAuth: list.auth.length > 0, addressRules: list.clients.length > 0 } : null, forwardAuth: proxy !== null && proxy.forwardAuthUrl !== null,
      clientCa: proxy !== null && proxy.clientCaCertificateId !== null, adminAllowList: false, threshold: proxy?.wafAnomalyThreshold ?? null, exclusions: proxy ? security.exclusions.list(proxy.id) : [],
      hasAdvancedConfig: host.advancedConfig !== "" || (proxy?.locations.some((location) => location.advancedConfig !== "") ?? false) };
  };
  const adminExplainHost = (name: string): ExplainHost => {
    const admin = settings.read().security.adminHost;
    return { kind: "admin", id: null, name, rateLimit: "relaxed", country: null, accessList: null, forwardAuth: false, clientCa: admin.clientCaCertificateId !== null,
      adminAllowList: admin.allowCidrs.length > 0, hasAdvancedConfig: false, threshold: null, exclusions: [] };
  };
  const filter = (input: { ip?: string | undefined; pathPrefix?: string | undefined }) => {
    const matches = input.ip === undefined ? undefined : addressMatcher(input.ip, settings.read().security.privacyLogging), prefix = input.pathPrefix;
    return (entry: { clientIp: string; uri: string }) => (!matches || matches(entry.clientIp)) && (prefix === undefined || redactedPath(entry.uri).startsWith(prefix));
  };

  const overview = define({ name: "get_overview", title: "Overview", input: schemas.OverviewInputSchema, output: schemas.OverviewOutputSchema,
    description: "Versions, health, configuration drift, host counts, open advisories and certificates that expire soon. Start here for a general question.",
    async run(_input, { principal }) {
      services.intel.refresh();
      const current = settings.read(), engine = services.engine.status(), hostLists = lists(principal);
      const [inventory, crowdsec] = await Promise.all([available(services.intel.inventory()), available(security.status())]);
      const open = services.intel.store.allAdvisories().filter((advisory) => advisory.status === "open"), at = now().getTime();
      const tally = (severity: string) => open.filter((advisory) => advisory.severity === severity).length;
      const counted = (items: readonly { enabled: boolean }[]) => ({ total: items.length, enabled: items.filter((item) => item.enabled).length });
      const modes = (mode: string) => hostLists.proxy.filter((host) => host.enabled && host.wafMode === mode).length;
      const expiring = certificates(principal).flatMap((item) => item.notAfter !== null && daysLeft(item.notAfter, at) < EXPIRY_DAYS ?
        [{ id: item.id, name: item.name, domainNames: item.domainNames.slice(0, 10), expiresAt: item.notAfter, daysLeft: daysLeft(item.notAfter, at) }] : []).sort((a, b) => a.daysLeft - b.daysLeft);
      const components = (inventory?.items ?? []).map((item) => ({ name: item.label, version: item.version, latestVersion: item.latestVersion, newer: item.newer }));
      let crsVersion: string | null = null;
      try { crsVersion = security.crs.read().crsVersion; } catch { crsVersion = null; }
      return { output: { version: APP_VERSION, components: components.slice(0, schemas.LIST_LIMIT),
        nginx: { running: engine.running, restarts: engine.restarts, currentGeneration: engine.currentGeneration, lastApply: engine.lastApply?.status ?? null, configurationDrift: engine.drift.detected },
        crowdsec: crowdsec ? { running: crowdsec.running, restarts: crowdsec.restarts, api: crowdsec.lapi, activeDecisions: crowdsec.activeDecisions, alertsLast24h: crowdsec.alertsLast24h } : null,
        hosts: { proxy: counted(hostLists.proxy), redirection: counted(hostLists.redirection), dead: counted(hostLists.dead), stream: counted(hostLists.stream) },
        waf: { off: modes("off"), detect: modes("detect"), block: modes("block"), crsVersion, strictness: current.security.paranoiaLevel, tuningApplied: security.tuningApplied() },
        openAdvisories: { critical: tally("critical"), high: tally("high"), medium: tally("medium"), low: tally("low") }, expiringCertificates: expiring.slice(0, schemas.LIST_LIMIT),
        accessLog: { enabled: current.logs.enabled, retentionDays: current.logs.retentionDays }, adminHostEnabled: current.security.adminHost.enabled,
        notificationChannelsEnabled: services.notify.status().channelsEnabled, truncated: components.length > schemas.LIST_LIMIT || expiring.length > schemas.LIST_LIMIT } };
    } });

  const review = define({ name: "review_configuration", title: "Review configuration", input: schemas.ReviewInputSchema, output: schemas.ReviewOutputSchema,
    description: "Findings about missing or risky settings, computed by Menshen and sorted by severity, for one host or for everything. An empty list means nothing was found; do not add findings of your own as facts.",
    run(input, { principal }) {
      const current = settings.read(), hostLists = lists(principal), errors = new Map<number, number>();
      const located = input.host === undefined ? null : typeof input.host === "string" || input.host.kind !== "stream" ? locate(input.host, principal) : { kind: "stream" as const, id: input.host.id };
      if (input.host !== undefined && (!located || !hostLists[located.kind].some((host) => host.id === located.id))) return Promise.reject(missing());
      const page = located && located.kind !== "proxy" ? null : accessLogs.read({ kind: "http", from: since(60), status: "5xx", limit: 1, ...(located ? { hostId: located.id, hostKind: "proxy" } : {}) }, (entry) => {
        if (isHttp(entry) && entry.hostKind === "proxy" && entry.hostId !== null && !entry.stopped && (entry.status === 502 || entry.status === 504)) errors.set(entry.hostId, (errors.get(entry.hostId) ?? 0) + 1);
        return false;
      });
      const plain = { disabledCategories: [], exclusions: [], upstreamErrors: 0, accessListId: null };
      const entries: ReviewHost[] = [
        ...hostLists.proxy.map((host) => ({ kind: "proxy" as const, id: host.id, name: host.domainNames[0]!, enabled: host.enabled, certificateId: host.certificateId, sslForced: host.sslForced || host.clientCaCertificateId !== null,
          hstsEnabled: host.hstsEnabled, wafMode: host.wafMode, disabledCategories: host.wafDisabledCategories, exclusions: security.exclusions.list(host.id), upstreamErrors: errors.get(host.id) ?? 0, accessListId: host.accessListId })),
        ...hostLists.redirection.map((host) => ({ ...plain, kind: "redirection" as const, id: host.id, name: host.domainNames[0]!, enabled: host.enabled, certificateId: host.certificateId, sslForced: host.sslForced, hstsEnabled: host.hstsEnabled, wafMode: host.wafMode })),
        ...hostLists.dead.map((host) => ({ ...plain, kind: "dead" as const, id: host.id, name: host.domainNames[0]!, enabled: host.enabled, certificateId: host.certificateId, sslForced: host.sslForced, hstsEnabled: host.hstsEnabled, wafMode: host.wafMode })),
        ...hostLists.stream.map((host) => ({ ...plain, kind: "stream" as const, id: host.id, name: `:${host.incomingPort}`, enabled: host.enabled, certificateId: null, sslForced: false, hstsEnabled: false, wafMode: null })),
      ];
      const selected = located ? entries.filter((host) => host.kind === located.kind && host.id === located.id) : entries;
      if (!located) services.intel.refresh();
      const findings = reviewConfiguration({ hosts: selected, now: now().getTime(), certificates: certificates(principal).filter((item) => !located || selected.some((host) => host.certificateId === item.id)),
        system: located ? null : { accessLists: all((query) => hosts.accessLists.list(query, principal)).map((list) => ({ id: list.id, name: list.name })),
          usedAccessLists: new Set(entries.flatMap((host) => host.accessListId === null ? [] : [host.accessListId])), channelsEnabled: services.notify.status().channelsEnabled,
          adminHostEnabled: current.security.adminHost.enabled, advisories: services.intel.store.allAdvisories().filter((advisory) => advisory.status === "open").map(({ component, severity }) => ({ component, severity })),
          accessLogEnabled: current.logs.enabled, hubAutoUpdate: current.updates.autoApply.hubRules, tuningApplied: security.tuningApplied() } }, language());
      return Promise.resolve({ output: { findings: findings.slice(0, schemas.LIST_LIMIT), total: findings.length, truncated: findings.length > schemas.LIST_LIMIT, unavailable: page?.truncated ? ["access_log" as const] : [] },
        ...(located ? { host: { kind: located.kind, id: located.id } } : {}) });
    } });

  const explain = define({ name: "explain_block", title: "Explain a blocked request", input: schemas.ExplainInputSchema, output: schemas.ExplainOutputSchema,
    description: "Why requests to a host failed or were blocked. Menshen decides the verdict from its access log, WAF alerts and bans; report the verdict and message as given. " +
      "stopped_unknown means the cause is not known: say so and do not guess. Remedies are listed from the narrowest to the widest.",
    async run(input, { principal }) {
      const lang = language(), current = settings.read(), from = since(input.minutes), to = now().toISOString(), matches = filter(input);
      const admin = typeof input.host === "string" && input.host === adminName() ? input.host : null, located = admin === null ? locate(input.host, principal) : null;
      const base = { from, to, notice: schemas.NOTICE };
      const name = located ? record(located.kind, located.id, principal).domainNames[0]! : typeof input.host === "string" ? input.host : "";
      const groups: schemas.BlockGroup[] = [];
      if (admin === null && !located?.enabled) {
        const names = new Set(located ? record(located.kind, located.id, principal).domainNames : [name]);
        const page = accessLogs.read({ kind: "http", from, limit: 500 }, (entry) => isHttp(entry) && entry.hostKind === "default" && names.has(entry.host.toLowerCase()) && matches(entry));
        groups.push(explainMissingHost(name, located ? { kind: located.kind, name } : null, httpItems(page), lang));
        if (!located) return { output: { ...base, host: null, groups, truncated: page.truncated, accessLogEnabled: page.enabled, accessLogOldestAt: page.oldestAt } };
      }
      const host = located ? explainHost(located, principal) : adminExplainHost(name);
      const page = accessLogs.read({ kind: "http", from, limit: 500, ...(located ? { hostId: located.id, hostKind: located.kind } : {}) }, (entry) => isHttp(entry) &&
        (located !== null || entry.hostKind === "admin") && (entry.status >= 400 || (entry.stopped && entry.status === 200)) && matches(entry));
      const requests = httpItems(page), needed = !requests.length || requests.some((entry) => entry.stopped);
      const [alerts, decisions] = needed ? await Promise.all([
        available(security.alerts.evidence({ page: 1, perPage: 100, from: new Date(Date.parse(from) - 60000).toISOString(), ...(input.ip === undefined ? {} : { ip: input.ip }) })),
        available(security.decisions.all())]) : [{ items: [], truncated: false }, []];
      const evidence = requests.length || !alerts ? alerts : { ...alerts, items: alerts.items.filter((alert) => Date.parse(alert.at) >= Date.parse(from) && matches({ clientIp: alert.sourceIp, uri: alert.uri })) };
      const result = explainBlock({ host, requests, ip: input.ip ?? null, from, log: { enabled: page.enabled, oldestAt: page.oldestAt, truncated: page.truncated }, alerts: evidence, decisions, crs: crsIndex(),
        settings: { anonymised: current.security.privacyLogging, community: current.security.communityBlocklist, failClosed: current.security.appsecFailureAction === "deny" } }, lang);
      groups.push(...result.groups.filter((group) => !groups.length || group.verdict !== "no_match"));
      return { output: { ...base, host: { kind: host.kind, id: host.id, name: host.name }, groups: groups.slice(0, schemas.GROUP_LIMIT), truncated: result.truncated || groups.length > schemas.GROUP_LIMIT,
        accessLogEnabled: page.enabled, accessLogOldestAt: page.oldestAt }, ...(located ? { host: { kind: located.kind, id: located.id } } : {}) };
    } });

  const listHosts = define({ name: "list_hosts", title: "List hosts", input: schemas.ListHostsInputSchema, output: schemas.ListHostsOutputSchema,
    description: "Proxy hosts, redirection hosts, 404 hosts and streams with destination, certificate, WAF mode and health check state. At most 50 are returned; narrow the list with kind or domain.",
    run(input, { principal }) {
      const hostLists = lists(principal);
      const names = (host: { domainNames?: readonly string[] }) => input.domain === undefined || (host.domainNames?.some((name) => name.includes(input.domain!)) ?? false);
      const items = [...hostLists.proxy.filter(names).map(summary.proxy), ...hostLists.redirection.filter(names).map(summary.redirection),
        ...hostLists.dead.filter(names).map(summary.dead), ...(input.domain === undefined ? hostLists.stream.map(summary.stream) : [])]
        .filter((host) => (input.kind === undefined || host.kind === input.kind) && (input.enabled === undefined || host.enabled === input.enabled));
      return Promise.resolve({ output: { hosts: items.slice(0, schemas.LIST_LIMIT), total: items.length, truncated: items.length > schemas.LIST_LIMIT } });
    } });

  const getHost = define({ name: "get_host", title: "Host details", input: schemas.GetHostInputSchema, output: schemas.GetHostOutputSchema,
    description: "Settings of one host: TLS, WAF with exclusions, access rules and locations. Secrets, user names and the text of advanced nginx config are never included.",
    run(input, { principal }) {
      if (typeof input.host !== "string" && input.host.kind === "stream") {
        const id = input.host.id, stream = all((query) => hosts.streams.list(query, principal)).find((item) => item.id === id);
        if (!stream) return Promise.reject(missing());
        return Promise.resolve({ host: { kind: "stream", id }, output: { ...summary.stream(stream), createdAt: stream.createdAt, updatedAt: stream.updatedAt, hasAdvancedConfig: false, tls: null, waf: null,
          access: { accessList: null, forwardAuth: false, countryMode: stream.geoMode, countries: stream.geoCountries, countryRuleActive: stream.geoMode !== "off" && geoipReady(), rateLimit: null, crowdsecBans: stream.crowdsecBans },
          headerPreset: null, hasCustomCsp: false, caching: null, websockets: null, locations: [],
          stream: { tcp: stream.tcpForwarding, udp: stream.udpForwarding, allowedSources: stream.allowedSources.length }, truncated: false } });
      }
      const located = locate(input.host, principal);
      if (!located) return Promise.reject(missing());
      const { kind, id } = located, host = record(kind, id, principal), proxy = kind === "proxy" ? hosts.proxy.get(id, principal) : null;
      const base = kind === "proxy" ? summary.proxy(hosts.proxy.get(id, principal)) : kind === "redirection" ? summary.redirection(hosts.redirection.get(id, principal)) : summary.dead(hosts.dead.get(id, principal));
      const certificate = host.certificateId === null ? undefined : certificates(principal).find((item) => item.id === host.certificateId);
      const list = proxy?.accessListId ? hosts.accessLists.get(proxy.accessListId, principal) : null, exclusions = proxy ? security.exclusions.list(id) : [], locations = proxy?.locations ?? [];
      return Promise.resolve({ host: { kind, id }, output: { ...base, domainNames: host.domainNames.slice(0, 100), createdAt: host.createdAt, updatedAt: host.updatedAt, hasAdvancedConfig: host.advancedConfig !== "",
        tls: { certificate: certificate ? { id: certificate.id, status: certificate.status, expiresAt: certificate.notAfter } : null, forceHttps: host.sslForced, http3: host.http3, hsts: host.hstsEnabled,
          hstsSubdomains: host.hstsSubdomains, hstsPreload: host.hstsPreload, clientCertificateRequired: proxy !== null && proxy.clientCaCertificateId !== null },
        waf: { mode: host.wafMode, remediation: proxy?.wafRemediation ?? null, strictness: proxy?.wafParanoiaLevel ?? settings.read().security.paranoiaLevel, blockingThreshold: proxy?.wafAnomalyThreshold ?? DEFAULT_THRESHOLD,
          bodyInspection: proxy?.wafBodyInspection ?? true, disabledCategories: proxy?.wafDisabledCategories ?? [], exclusions: exclusions.slice(0, schemas.LIST_LIMIT).map((item) =>
            item.kind === "rule_id" ? { kind: item.kind, ruleId: item.value } : item.kind === "rule_name" ? { kind: item.kind, ruleName: item.value } :
              item.kind === "path" ? { kind: item.kind, path: item.value } : { kind: item.kind, ruleId: item.ruleId, target: item.target }) },
        access: { accessList: list ? { id: list.id, name: list.name, basicAuth: list.auth.length > 0, addressRules: list.clients.length } : null, forwardAuth: proxy !== null && proxy.forwardAuthUrl !== null,
          countryMode: host.geoMode, countries: host.geoCountries, countryRuleActive: host.geoMode !== "off" && geoipReady(), rateLimit: proxy?.rateLimitPreset ?? null, crowdsecBans: true },
        headerPreset: host.headerPreset, hasCustomCsp: host.customCsp !== "", caching: proxy?.cachingEnabled ?? null, websockets: proxy?.allowWebsocketUpgrade ?? null,
        locations: locations.slice(0, schemas.LIST_LIMIT).map((item) => ({ path: item.path, destination: `${item.forwardScheme}://${item.forwardHost}:${item.forwardPort}`, hasAdvancedConfig: item.advancedConfig !== "" })),
        stream: null, truncated: exclusions.length > schemas.LIST_LIMIT || locations.length > schemas.LIST_LIMIT } });
    } });
  const geoipReady = () => { const geoip = security.geoip.status(); return geoip.enabled && geoip.available; };

  const searchLog = define({ name: "search_access_log", title: "Search the access log", input: schemas.SearchLogInputSchema, output: schemas.SearchLogOutputSchema,
    description: "Newest HTTP requests first, at most 50. Query values are replaced by [redacted]. To learn why something was blocked use explain_block instead of judging log lines yourself.",
    run(input, { principal }) {
      const matches = filter(input), admin = typeof input.host === "string" && input.host === adminName(), located = input.host === undefined || admin ? null : locate(input.host, principal);
      const name = typeof input.host === "string" ? input.host : null;
      const page = accessLogs.read({ kind: "http", from: since(input.minutes), limit: input.limit, ...(located ? { hostId: located.id, hostKind: located.kind } : {}),
        ...(input.status === undefined ? {} : { status: input.status }), ...(input.stopped === undefined ? {} : { stopped: input.stopped }) }, (entry) => isHttp(entry) && matches(entry) &&
        (input.host === undefined || located !== null || (admin ? entry.hostKind === "admin" : entry.host.toLowerCase() === name)));
      return Promise.resolve({ output: { items: httpItems(page).map((entry) => ({ time: entry.time, clientIp: redactText(entry.clientIp, 64), country: countryOf(entry.country), hostKind: entry.hostKind, hostId: entry.hostId,
        host: redactText(entry.host), method: redactText(entry.method, 16), uri: redactUri(entry.uri), protocol: redactText(entry.protocol, 16), status: entry.status,
        upstreamStatus: entry.upstreamStatus === null ? null : redactText(entry.upstreamStatus, 64), stopped: entry.stopped, bytesSent: entry.bytesSent, durationMs: entry.requestTimeMs,
        userAgent: redactText(entry.userAgent), referer: redactReferer(entry.referer) })), truncated: page.truncated, accessLogEnabled: page.enabled, accessLogOldestAt: page.oldestAt, notice: schemas.NOTICE },
      ...(located ? { host: { kind: located.kind, id: located.id } } : {}) });
    } });

  const listAlerts = define({ name: "list_waf_alerts", title: "List WAF alerts", input: schemas.ListAlertsInputSchema, output: schemas.ListAlertsOutputSchema,
    description: "WAF matches, newest first, at most 50, with rule numbers, category and matched parameter names. blocked is false for hosts that only record attacks.",
    async run(input, { principal }) {
      const located = input.host === undefined ? null : locate(input.host, principal);
      if (input.host !== undefined && !located) throw missing();
      const result = await security.alerts.evidence({ page: 1, perPage: 100, from: since(input.minutes), ...(input.ip === undefined ? {} : { ip: input.ip }) }), crs = crsIndex();
      const items = result.items.filter((alert) => !located || (alert.host?.kind === located.kind && alert.host.id === located.id));
      return { output: { items: items.slice(0, input.limit).map((alert) => ({ id: alert.id, time: alert.at, clientIp: redactText(alert.sourceIp, 64), country: countryOf(alert.sourceCountry),
        hostKind: alert.host?.kind ?? null, hostId: alert.host?.id ?? null, blocked: alert.blocked, method: redactText(alert.method, 16), uri: redactUri(alert.uri), score: alert.score,
        rules: describeRules(alert, crs).map((rule) => rule.output) })), truncated: result.truncated || items.length > input.limit, notice: schemas.NOTICE },
      ...(located ? { host: { kind: located.kind, id: located.id } } : {}) };
    } });

  const getRule = define({ name: "get_waf_rule", title: "WAF rule details", input: schemas.GetRuleInputSchema, output: schemas.GetRuleOutputSchema,
    description: "What a WAF rule checks, its category and strictness level, and which hosts exclude it.",
    async run(input, { principal }) {
      const lang = language(), numeric = !input.rule.includes("/"), rule = numeric ? crsIndex().get(input.rule) : undefined;
      const named = numeric ? undefined : (await security.rules.list()).find((item) => item.name === input.rule);
      if (!rule && !named) throw new ToolFailure("No such attack rule in the installed rule set.");
      const excluded = all((query) => hosts.proxy.list(query, principal)).flatMap((host): Exclusion[] => {
        const subject = { kind: "proxy" as const, id: host.id, name: host.domainNames[0]! };
        return [...security.exclusions.list(host.id).flatMap((item): Exclusion[] => (item.kind === "rule_id" || item.kind === "rule_name") && item.value === input.rule ? [{ host: subject, scope: "rule", target: null }] :
          item.kind === "target" && rule && (item.ruleId === null || item.ruleId === input.rule) ? [{ host: subject, scope: "parameter", target: item.target }] : []),
        ...(rule && host.wafDisabledCategories.includes(rule.category) ? [{ host: subject, scope: "category" as const, target: null }] : [])];
      });
      const text = rule ? wafCategoryText(rule.category, lang) : null, own = rule ? security.crs.message(input.rule) : named?.description ?? null;
      return { output: { id: input.rule, type: rule ? "crs" as const : input.rule.startsWith("crowdsecurity/vpatch-") ? "virtual_patch" as const : "crowdsec" as const, category: rule?.category ?? null, categoryName: text?.name ?? null,
        paranoiaLevel: rule?.paranoia ?? null, runsAtGlobalStrictness: rule ? rule.paranoia <= settings.read().security.paranoiaLevel : true,
        checks: [own === null ? null : redactText(own, 1000), text?.summary].filter(Boolean).join(" — ") || null,
        cves: named ? [...new Set(`${named.name} ${named.tags.join(" ")}`.toUpperCase().match(/\bCVE-\d{4}-\d{4,7}\b/g) ?? [])].sort().slice(0, 20) : [],
        excludedBy: excluded.slice(0, schemas.LIST_LIMIT), truncated: excluded.length > schemas.LIST_LIMIT } };
    } });
  return [overview, review, explain, listHosts, getHost, searchLog, listAlerts, getRule];
}
function countryOf(value: string | null) { const parsed = schemas.CountrySchema.safeParse(value); return parsed.success ? parsed.data : null; }
