import { BlockList, isIP } from "node:net";
import { CountryCode, RuleId, RuleName, mcpExplainText, mcpHostPlace, mcpPagePlace } from "@npc/shared";
import type { Decision, GeoMode, HttpAccessEntry, Language, McpAccessRule, McpHostField, RateLimitPreset, WafCategoryKey, WafExclusion } from "@npc/shared";
import type { AlertEvidence } from "../security/alerts";
import { redactText, redactUri } from "./redact";
import { GROUP_LIMIT } from "./schemas";
import type { BlockGroup, Remedy, RuleOutput } from "./schemas";

export const JOIN_WINDOW_MS = 5000;
export const BOUNCER_DELAY_MS = 10000;
export const DEFAULT_THRESHOLD = 5;
const thresholdCeiling = 20;
export type CrsIndex = ReadonlyMap<string, { category: WafCategoryKey; paranoia: number }>;
export interface ExplainHost {
  kind: "proxy" | "redirection" | "dead" | "admin"; id: number | null; name: string; rateLimit: RateLimitPreset | null;
  country: { mode: GeoMode; countries: readonly string[] } | null; accessList: { basicAuth: boolean; addressRules: boolean } | null;
  forwardAuth: boolean; clientCa: boolean; adminAllowList: boolean; hasAdvancedConfig: boolean; threshold: number | null; exclusions: readonly WafExclusion[];
}
export interface ExplainFacts {
  host: ExplainHost; requests: readonly HttpAccessEntry[]; ip: string | null; from: string;
  log: { enabled: boolean; oldestAt: string | null; truncated: boolean };
  alerts: { items: readonly AlertEvidence[]; truncated: boolean } | null; decisions: readonly Decision[] | null; crs: CrsIndex;
  settings: { anonymised: boolean; community: boolean; failClosed: boolean };
}
type Sample = NonNullable<BlockGroup["sample"]>;
type Draft = Omit<BlockGroup, "count" | "firstAt" | "lastAt" | "sample" | "paths" | "clients">;
interface AttackRule { output: RuleOutput; elsewhere: boolean }

export const isBookkeepingRule = (id: string): boolean => /^(?:90[01][0-9]{3}|949[0-9]{3}|959[0-9]{3}|980[0-9]{3})$/.test(id);
export function describeRule(name: string, targets: readonly string[], crs: CrsIndex): RuleOutput | null {
  const id = /^(?:native_rule|native):([1-9][0-9]{0,6})$/.exec(name)?.[1];
  if (id === undefined) return { id: RuleName.safeParse(name).success ? name : redactText(name), type: name.startsWith("crowdsecurity/vpatch-") ? "virtual_patch" : "crowdsec", category: null, paranoiaLevel: null, targets: [] };
  if (isBookkeepingRule(id)) return null;
  const rule = crs.get(id);
  return { id, type: rule || /^9[1-4][0-9]{4}$/.test(id) ? "crs" : "crowdsec", category: rule?.category ?? null, paranoiaLevel: rule?.paranoia ?? null, targets: targets.slice(0, 20) };
}
export function describeRules(alert: AlertEvidence, crs: CrsIndex): AttackRule[] {
  return alert.rules.flatMap((rule) => {
    const output = describeRule(rule.name, rule.targets, crs);
    return output ? [{ output, elsewhere: rule.elsewhere }] : [];
  }).slice(0, 30);
}

function canonical(address: string): string {
  if (isIP(address) !== 6) return address;
  try { return new URL(`http://[${address}]/`).hostname.slice(1, -1); } catch { return address.toLowerCase(); }
}
export function anonymise(address: string): string {
  if (isIP(address) === 4) return address.replace(/[0-9]+$/, "0");
  if (isIP(address) !== 6) return address;
  const [head = "", tail] = canonical(address).split("::");
  const left = head === "" ? [] : head.split(":"), right = tail === undefined || tail === "" ? [] : tail.split(":");
  const groups = tail === undefined ? left : [...left, ...Array.from({ length: 8 - left.length - right.length }, () => "0"), ...right];
  return canonical(`${groups.slice(0, 3).join(":")}::`);
}
export function addressMatcher(address: string, anonymised: boolean): (logged: string) => boolean {
  const accepted = new Set([canonical(address), ...(anonymised ? [anonymise(address)] : [])]);
  return (logged) => accepted.has(canonical(logged));
}
function covers(decision: Decision, address: string, anonymised: boolean): boolean {
  const [network = "", prefix] = decision.value.split("/");
  const version = isIP(address);
  if (!version || isIP(network) !== version) return false;
  const bits = prefix === undefined ? (version === 4 ? 32 : 128) : Number(prefix);
  if (anonymised && bits > (version === 4 ? 24 : 48)) return false;
  const list = new BlockList();
  list.addSubnet(network, bits, version === 4 ? "ipv4" : "ipv6");
  return list.check(address, version === 4 ? "ipv4" : "ipv6");
}

export function joinAlerts(requests: readonly HttpAccessEntry[], alerts: readonly AlertEvidence[], host: { kind: string; id: number | null }): Map<HttpAccessEntry, AlertEvidence> {
  if (host.kind === "admin") return new Map();
  const byRequest = new Map<string, { alert: AlertEvidence; at: number; matches: (logged: string) => boolean }[]>();
  const key = (method: string, uri: string) => `${method.slice(0, 16)} ${uri.slice(0, 2048)}`;
  for (const alert of alerts) if (alert.blocked && (alert.host === null || (alert.host.kind === host.kind && alert.host.id === host.id))) {
    const name = key(alert.method, alert.uri), entries = byRequest.get(name), entry = { alert, at: Date.parse(alert.at), matches: addressMatcher(alert.sourceIp, true) };
    if (entries) entries.push(entry); else byRequest.set(name, [entry]);
  }
  const pairs: { request: HttpAccessEntry; alert: AlertEvidence; distance: number }[] = [];
  for (const request of requests) if (request.stopped) {
    const time = Date.parse(request.time);
    for (const { alert, at, matches } of byRequest.get(key(request.method, request.uri)) ?? []) {
      const distance = Math.abs(time - at);
      if (distance <= JOIN_WINDOW_MS && matches(request.clientIp)) pairs.push({ request, alert, distance });
    }
  }
  const joined = new Map<HttpAccessEntry, AlertEvidence>(), used = new Set<number>();
  for (const { request, alert } of pairs.sort((a, b) => a.distance - b.distance)) if (!joined.has(request) && !used.has(alert.id)) { joined.set(request, alert); used.add(alert.id); }
  return joined;
}

function frequent(samples: readonly Sample[]): Pick<BlockGroup, "paths" | "clients"> {
  const top = (values: readonly string[]) => {
    const counts = new Map<string, number>();
    for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
  };
  return { paths: top(samples.map((sample) => sample.uri.split("?")[0]!)).map(([path, count]) => ({ path, count })), clients: top(samples.map((sample) => sample.clientIp)).map(([ip, count]) => ({ ip, count })) };
}
export function explainBlock(facts: ExplainFacts, lang: Language): { groups: BlockGroup[]; truncated: boolean } {
  const { host } = facts;
  const place = (field: McpHostField) => mcpHostPlace(host.kind, host.name, field, lang);
  const draft = (verdict: BlockGroup["verdict"], message: string, remedies: Remedy[] = [], extra: Partial<Draft> = {}): Draft =>
    ({ verdict, rules: [], target: null, activeAccessRules: [], message, remedies, ...extra });

  const waf = (alert: AlertEvidence, captcha: boolean, fromAlert: boolean): Draft => {
    const rules = describeRules(alert, facts.crs), scored = rules.filter((rule) => rule.output.type === "crs"), others = rules.filter((rule) => rule.output.type !== "crs");
    const byTarget = new Map<string, string[]>();
    for (const rule of scored) for (const target of rule.output.targets) byTarget.set(target, [...byTarget.get(target) ?? [], rule.output.id]);
    const targets = [...byTarget.keys()], editable = host.kind === "proxy", remedies: Remedy[] = [];
    if (editable) {
      for (const [target, ids] of [...byTarget].slice(0, 5)) {
        const ruleId = ids.length === 1 ? ids[0]! : null;
        remedies.push({ action: "exclude_target", ruleId, target, where: place("waf_exclusions"),
          inPlace: host.exclusions.some((item) => item.kind === "target" && item.target === target && (item.ruleId === null || item.ruleId === ruleId)) });
      }
      for (const { output } of rules.slice(0, 10)) {
        const id = RuleId.safeParse(output.id), name = RuleName.safeParse(output.id);
        if (id.success || name.success) remedies.push({ action: "exclude_rule", ruleId: id.success ? id.data : null, ruleName: name.success ? name.data : null, where: place("waf_exclusions"),
          inPlace: host.exclusions.some((item) => (item.kind === "rule_id" || item.kind === "rule_name") && item.value === output.id) });
      }
      const from = host.threshold ?? DEFAULT_THRESHOLD;
      if (scored.length && !others.length && alert.score !== null && alert.score >= from && alert.score < thresholdCeiling) {
        remedies.push({ action: "raise_threshold", from, to: alert.score + 1, where: place("waf_threshold") });
      }
    }
    return draft("waf_rule", mcpExplainText.waf({ rules: rules.map((rule) => rule.output.id), targets, captcha, fromAlert, crsRemedy: editable && targets.length > 0,
      elsewhere: editable && targets.length ? scored.filter((rule) => rule.elsewhere).map((rule) => rule.output.id) : [], severalTargets: editable && targets.length > 1,
      named: editable ? others.filter((rule) => !RuleId.safeParse(rule.output.id).success).map((rule) => rule.output.id) : [], noExclusions: !editable }, lang),
    remedies, { rules: rules.map((rule) => rule.output), target: targets.length === 1 ? targets[0]! : null });
  };
  const ban = (decision: Decision, logged: boolean): Draft => draft("ip_ban", mcpExplainText.ban({ value: decision.value, type: decision.type, origin: redactText(decision.origin, 100),
    reason: RuleName.safeParse(decision.reason).success ? decision.reason : null, expiresAt: decision.expiresAt, logged }, lang),
  [{ action: "unban", ip: decision.value, where: mcpPagePlace("decisions", lang) }]);
  const activeBans = (address: string | null): Decision[] => address === null ? [] : (facts.decisions ?? []).filter((decision) => covers(decision, address, false));
  const oldestAlert = facts.alerts?.truncated ? Math.min(...facts.alerts.items.map((alert) => Date.parse(alert.at))) : -Infinity;

  const stopped = (entry: HttpAccessEntry, alert: AlertEvidence | undefined): Draft => {
    if (alert) return waf(alert, entry.status < 400, false);
    if (entry.status === 499 || entry.status >= 500) return draft("nginx_answered", mcpExplainText.checkInterrupted(entry.status, lang));
    const time = Date.parse(entry.time);
    const bans = facts.settings.anonymised && facts.ip !== null ? activeBans(facts.ip) : (facts.decisions ?? []).filter((decision) => covers(decision, entry.clientIp, facts.settings.anonymised));
    const incomplete = time - JOIN_WINDOW_MS <= oldestAlert, latest = facts.alerts === null || incomplete ? time - BOUNCER_DELAY_MS : time + 1000;
    const active = bans.find((decision) => Date.parse(decision.createdAt) <= latest);
    if (active) return ban(active, true);
    return draft("stopped_unknown", mcpExplainText.stoppedUnknown({ alertsUnavailable: facts.alerts === null, alertsTruncated: incomplete,
      decisionsUnavailable: facts.decisions === null, laterDecision: bans.length > 0, anonymised: facts.settings.anonymised && facts.ip === null,
      community: facts.settings.community, failClosed: facts.settings.failClosed }, lang));
  };
  const access = (entry: HttpAccessEntry): Draft => {
    const listed = entry.country !== null && (host.country?.countries.includes(entry.country) ?? false);
    const countryBlocks = entry.status === 403 && host.country !== null && host.country.mode !== "off" && (host.country.mode === "allow" ? !listed : listed);
    const rules: McpAccessRule[] = countryBlocks ? ["country"] : [
      ...(host.accessList && (entry.status === 401 ? host.accessList.basicAuth : host.accessList.addressRules) ? ["access_list" as const] : []),
      ...(host.forwardAuth ? ["forward_auth" as const] : []), ...(host.adminAllowList && entry.status === 403 ? ["admin_allow_list" as const] : [])];
    return draft("access_rule", mcpExplainText.access({ status: entry.status, rules, country: entry.country, countryBlocks, advanced: host.hasAdvancedConfig }, lang),
      rules.map((rule) => ({ action: "review_access_rule", rule, where: rule === "admin_allow_list" ? mcpPagePlace("admin_host", lang) : place(rule) })), { activeAccessRules: rules });
  };
  const answered = (entry: HttpAccessEntry): Draft => {
    const upstream = /([0-9]{3})\s*$/.exec(entry.upstreamStatus ?? "")?.[1];
    if (entry.status === 502 || entry.status === 504) return draft("upstream_down", mcpExplainText.upstreamDown(entry.status, lang), host.kind === "proxy" ? [{ action: "check_upstream", where: place("upstream") }] : []);
    if (entry.status !== 499 && upstream !== undefined && Number(upstream) === entry.status) return draft("upstream_answered", mcpExplainText.upstreamAnswered(entry.status, lang));
    if (upstream === undefined && entry.status === 429) {
      const next = host.rateLimit === "strict" ? "standard" : host.rateLimit === "standard" ? "relaxed" : null;
      return draft("rate_limit", mcpExplainText.rateLimit(host.rateLimit, lang), next && host.rateLimit && host.kind === "proxy" ? [{ action: "raise_rate_limit", from: host.rateLimit, to: next, where: place("rate_limit") }] : []);
    }
    if (upstream === undefined && entry.status === 413) return draft("body_too_large", mcpExplainText.bodyTooLarge(lang), host.kind === "admin" ? [] : [{ action: "raise_body_limit", where: place("server_config") }]);
    if (upstream === undefined && (entry.status === 401 || entry.status === 403)) return access(entry);
    return draft("nginx_answered", mcpExplainText.nginxAnswered({ status: entry.status, dead: host.kind === "dead", clientCa: host.clientCa, forwardAuth: host.forwardAuth }, lang));
  };

  const groups = new Map<string, BlockGroup>(), samples = new Map<BlockGroup, Sample[]>(), none = { count: 0, firstAt: null, lastAt: null, sample: null, paths: [], clients: [] };
  const add = (result: Draft, status: number | null, at: string, sample: Sample) => {
    const key = JSON.stringify([result.verdict, status, result.message, result.rules.map((rule) => rule.id), result.remedies.map((remedy) => remedy.action)]);
    const group = groups.get(key);
    if (!group) {
      const first = { ...result, count: 1, firstAt: at, lastAt: at, sample, paths: [], clients: [] };
      groups.set(key, first); samples.set(first, [sample]);
      return;
    }
    group.count++; samples.get(group)?.push(sample);
    if (Date.parse(at) < Date.parse(group.firstAt!)) group.firstAt = at;
    if (Date.parse(at) > Date.parse(group.lastAt!)) { group.lastAt = at; group.sample = sample; }
    const raise = group.remedies.findIndex((remedy) => remedy.action === "raise_threshold"), other = result.remedies.find((remedy) => remedy.action === "raise_threshold");
    const current = group.remedies.at(raise);
    if (raise >= 0 && other && current?.action === "raise_threshold" && other.to > current.to) group.remedies.splice(raise, 1, other);
  };
  const joined = joinAlerts(facts.requests, facts.alerts?.items ?? [], host);
  for (const entry of facts.requests) add(entry.stopped ? stopped(entry, joined.get(entry)) : answered(entry), entry.status, entry.time, sampleOf(entry));
  if (!facts.requests.length) {
    for (const alert of facts.alerts?.items ?? []) if (alert.blocked && alert.host?.kind === host.kind && alert.host.id === host.id) {
      add(waf(alert, false, true), null, alert.at, { time: alert.at, clientIp: redactText(alert.sourceIp, 64), country: CountryCode.safeParse(alert.sourceCountry).data ?? null,
        method: redactText(alert.method, 16), uri: redactUri(alert.uri), status: null, upstreamStatus: null, userAgent: "" });
    }
    const [decision] = activeBans(facts.ip);
    if (decision) groups.set("ban", { ...ban(decision, false), ...none });
  }
  if (!groups.size) groups.set("none", { ...draft("no_match", mcpExplainText.noMatch({ enabled: facts.log.enabled, oldestAt: facts.log.oldestAt, truncated: facts.log.truncated }, lang),
    facts.log.enabled ? [] : [{ action: "enable_access_log", where: mcpPagePlace("log_settings", lang) }]), ...none });
  for (const [group, items] of samples) Object.assign(group, frequent(items));
  const sorted = [...groups.values()].sort((a, b) => Date.parse(b.lastAt ?? facts.from) - Date.parse(a.lastAt ?? facts.from));
  return { groups: sorted.slice(0, GROUP_LIMIT), truncated: sorted.length > GROUP_LIMIT || facts.log.truncated };
}

function sampleOf(entry: HttpAccessEntry): Sample {
  return { time: entry.time, clientIp: redactText(entry.clientIp, 64), country: CountryCode.safeParse(entry.country).data ?? null, method: redactText(entry.method, 16), uri: redactUri(entry.uri),
    status: entry.status, upstreamStatus: entry.upstreamStatus === null ? null : redactText(entry.upstreamStatus, 64), userAgent: redactText(entry.userAgent) };
}
export function explainMissingHost(name: string, disabled: { kind: "proxy" | "redirection" | "dead"; name: string } | null, requests: readonly HttpAccessEntry[], lang: Language): BlockGroup {
  const newest = requests[0], times = requests.map((entry) => entry.time);
  return { verdict: "unknown_host", count: requests.length, firstAt: times.at(-1) ?? null, lastAt: times[0] ?? null, sample: newest ? sampleOf(newest) : null, ...frequent(requests.map(sampleOf)), rules: [], target: null, activeAccessRules: [],
    message: disabled ? mcpExplainText.disabledHost(disabled.name, requests.length, lang) : mcpExplainText.unknownHost(name, requests.length, lang),
    remedies: [disabled ? { action: "enable_host", where: mcpHostPlace(disabled.kind, disabled.name, "enabled", lang) } : { action: "add_host", where: mcpPagePlace("proxy_hosts", lang) }] };
}
