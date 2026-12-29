import { ProposalRiskSchema } from "@npc/shared";
import type { GeoMode, HeaderPreset, ProposalFieldName, ProposalOperation, ProposalRisk, RateLimitPreset, SecuritySettings, Settings, WafMode, WafRemediation } from "@npc/shared";
import { DEFAULT_THRESHOLD } from "../mcp/explain";

export interface LocationValues { path: string; forwardScheme: string; forwardHost: string; forwardPort: number; advancedConfig: string }
export interface HostValues {
  enabled?: boolean; domainNames?: readonly string[]; certificateId?: number | null; accessListId?: number | null;
  sslForced?: boolean; hstsEnabled?: boolean; hstsSubdomains?: boolean;
  wafMode?: WafMode; wafRemediation?: WafRemediation; wafBodyInspection?: boolean; wafParanoiaLevel?: number | null;
  wafDisabledCategories?: readonly string[]; wafAnomalyThreshold?: number | null; headerPreset?: HeaderPreset;
  geoMode?: GeoMode; geoCountries?: readonly string[]; rateLimitPreset?: RateLimitPreset; locations?: readonly LocationValues[];
  tcpForwarding?: boolean; udpForwarding?: boolean; allowedSources?: readonly string[]; crowdsecBans?: boolean;
}
export type SettingValues = Pick<SecuritySettings, "paranoiaLevel" | "appsecFailureAction" | "appsecBodyLimitBytes"> &
  { logs: Settings["logs"]; autoApply: Settings["updates"]["autoApply"] };

const wafModes: readonly unknown[] = ["off", "detect", "block"];
const headerPresets: readonly unknown[] = ["basic", "custom", "strict"];
const rateLimits: readonly unknown[] = ["off", "relaxed", "standard", "strict"];
const lowered = (order: readonly unknown[], before: unknown, after: unknown) => order.indexOf(after) < order.indexOf(before);
const lacks = (values: readonly string[] | undefined, others: readonly string[] | undefined) => (values ?? []).some((value) => !(others ?? []).includes(value));
const differs = (before: readonly string[] | undefined, after: readonly string[] | undefined) => lacks(before, after) || lacks(after, before);
const destination = (location: LocationValues) => `${location.forwardScheme}://${location.forwardHost}:${location.forwardPort}`;

export const newHostBaseline: HostValues = { enabled: false, wafMode: "detect", wafRemediation: "ban", wafBodyInspection: true, wafParanoiaLevel: null,
  wafDisabledCategories: [], wafAnomalyThreshold: null, headerPreset: "basic", rateLimitPreset: "off", crowdsecBans: true };

function locationRisks(before: readonly LocationValues[], after: readonly LocationValues[]): ProposalRisk[] {
  const next = new Map(after.map((location) => [location.path, location]));
  const kept = before.filter((location) => next.has(location.path));
  const changed = kept.length !== before.length || kept.length !== after.length || kept.some((location) => destination(location) !== destination(next.get(location.path)!));
  return [...(before.some((location) => location.advancedConfig !== "" && !next.has(location.path)) ? ["deletes" as const] : []), ...(changed ? ["destination_changed" as const] : [])];
}

type HostRule = (before: HostValues, after: HostValues, strictness: number) => ProposalRisk[];
const when = (condition: boolean, risk: ProposalRisk): ProposalRisk[] => condition ? [risk] : [];
const switchedOff = (was: boolean | undefined, is: boolean | undefined) => was === true && is === false;
const service = (was: boolean | undefined, is: boolean | undefined) => [...when(was === false && is === true, "service_exposed"), ...when(switchedOff(was, is), "service_stopped")];
const moved: HostRule = () => ["destination_changed"];
const hostRules: ReadonlyMap<ProposalFieldName, HostRule> = new Map<ProposalFieldName, HostRule>([
  ["domainNames", (before, after) => [...when(lacks(after.domainNames, before.domainNames), "service_exposed"), ...when(lacks(before.domainNames, after.domainNames), "service_stopped")]],
  ["enabled", (before, after) => service(before.enabled, after.enabled)],
  ["tcpForwarding", (before, after) => service(before.tcpForwarding, after.tcpForwarding)],
  ["udpForwarding", (before, after) => service(before.udpForwarding, after.udpForwarding)],
  ["incomingPort", () => ["service_exposed", "service_stopped"]],
  ["forwardScheme", moved], ["forwardHost", moved], ["forwardPort", moved], ["forwardDomainName", moved], ["forwardingHost", moved], ["forwardingPort", moved],
  ["locations", (before, after) => locationRisks(before.locations ?? [], after.locations ?? [])],
  ["certificateId", (before, after) => when(before.certificateId !== null && after.certificateId === null, "encryption_weaker")],
  ["sslForced", (before, after) => when(switchedOff(before.sslForced, after.sslForced), "encryption_weaker")],
  ["hstsEnabled", (before, after) => when(switchedOff(before.hstsEnabled, after.hstsEnabled), "encryption_weaker")],
  ["hstsSubdomains", (before, after) => when(switchedOff(before.hstsSubdomains, after.hstsSubdomains), "encryption_weaker")],
  ["accessListId", (before, after) => when(before.accessListId !== null && before.accessListId !== after.accessListId, "access_opened")],
  ["geoMode", (before, after) => when(before.geoMode !== "off" && before.geoMode !== after.geoMode, "access_opened")],
  ["geoCountries", (before, after) => when(before.geoMode !== "off" && differs(before.geoCountries, after.geoCountries), "access_opened")],
  ["allowedSources", (before, after) => when(!!before.allowedSources?.length && differs(before.allowedSources, after.allowedSources), "access_opened")],
  ["rateLimitPreset", (before, after) => when(lowered(rateLimits, before.rateLimitPreset, after.rateLimitPreset), "access_opened")],
  ["crowdsecBans", (before, after) => when(switchedOff(before.crowdsecBans, after.crowdsecBans), "access_opened")],
  ["wafMode", (before, after) => when(lowered(wafModes, before.wafMode, after.wafMode), "waf_off")],
  ["wafRemediation", (before, after) => when(before.wafRemediation === "ban" && after.wafRemediation === "captcha", "waf_weaker")],
  ["wafBodyInspection", (before, after) => when(switchedOff(before.wafBodyInspection, after.wafBodyInspection), "waf_weaker")],
  ["wafParanoiaLevel", (before, after, strictness) => when((after.wafParanoiaLevel ?? strictness) < (before.wafParanoiaLevel ?? strictness), "waf_weaker")],
  ["wafDisabledCategories", (before, after) => when(lacks(after.wafDisabledCategories, before.wafDisabledCategories), "waf_weaker")],
  ["wafAnomalyThreshold", (before, after) => when((after.wafAnomalyThreshold ?? DEFAULT_THRESHOLD) > (before.wafAnomalyThreshold ?? DEFAULT_THRESHOLD), "waf_weaker")],
  ["headerPreset", (before, after) => when(lowered(headerPresets, before.headerPreset, after.headerPreset), "waf_weaker")],
]);

export function hostFieldRisks(name: ProposalFieldName, before: HostValues, after: HostValues, strictness: number): ProposalRisk[] {
  return hostRules.get(name)?.(before, after, strictness) ?? [];
}

export function exclusionRisk(exclusion: Extract<ProposalOperation, { type: "add_waf_exclusion" }>["exclusion"]): ProposalRisk {
  return exclusion.kind === "path" && exclusion.value === "/" ? "waf_off" : "waf_weaker";
}

type SettingRule = readonly [ProposalRisk, (before: SettingValues, after: SettingValues) => boolean];
const settingRules: ReadonlyMap<ProposalFieldName, SettingRule> = new Map<ProposalFieldName, SettingRule>([
  ["paranoiaLevel", ["waf_weaker", (before, after) => after.paranoiaLevel < before.paranoiaLevel]],
  ["appsecFailureAction", ["fail_open", (before, after) => before.appsecFailureAction === "deny" && after.appsecFailureAction === "passthrough"]],
  ["appsecBodyLimitBytes", ["waf_weaker", (before, after) => after.appsecBodyLimitBytes < before.appsecBodyLimitBytes]],
  ["logEnabled", ["logs_reduced", (before, after) => switchedOff(before.logs.enabled, after.logs.enabled)]],
  ["logRetentionDays", ["logs_reduced", (before, after) => after.logs.retentionDays < before.logs.retentionDays]],
  ["logMaxTotalMiB", ["logs_reduced", (before, after) => after.logs.maxTotalMiB < before.logs.maxTotalMiB]],
  ["autoUpdateHubRules", ["updates_off", (before, after) => switchedOff(before.autoApply.hubRules, after.autoApply.hubRules)]],
  ["autoUpdateGeoip", ["updates_off", (before, after) => switchedOff(before.autoApply.geoip, after.autoApply.geoip)]],
  ["autoUpdateCloudflare", ["updates_off", (before, after) => switchedOff(before.autoApply.cloudflare, after.autoApply.cloudflare)]],
  ["autoUpdateIpsRules", ["updates_off", (before, after) => switchedOff(before.autoApply.ipsRules, after.autoApply.ipsRules)]],
]);

export function settingRisk(name: ProposalFieldName, before: SettingValues, after: SettingValues): ProposalRisk | null {
  const rule = settingRules.get(name);
  return rule?.[1](before, after) ? rule[0] : null;
}

export function collectRisks(risks: Iterable<ProposalRisk | null>): ProposalRisk[] {
  const found = new Set(risks);
  return ProposalRiskSchema.options.filter((risk) => found.has(risk));
}
