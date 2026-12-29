import { expect, test } from "bun:test";
import type { ProposalFieldName, ProposalRisk } from "@npc/shared";
import { collectRisks, exclusionRisk, hostFieldRisks, settingRisk } from "./risks";
import type { HostValues, SettingValues } from "./risks";

const location = { path: "/api/", forwardScheme: "http", forwardHost: "10.0.0.5", forwardPort: 80, advancedConfig: "" };
type Case = [ProposalFieldName, HostValues, HostValues, ProposalRisk[]];
const cases: Case[] = [
  ["wafMode", { wafMode: "block" }, { wafMode: "detect" }, ["waf_off"]], ["wafMode", { wafMode: "detect" }, { wafMode: "off" }, ["waf_off"]],
  ["wafMode", { wafMode: "off" }, { wafMode: "detect" }, []], ["wafMode", { wafMode: "detect" }, { wafMode: "block" }, []],
  ["wafRemediation", { wafRemediation: "ban" }, { wafRemediation: "captcha" }, ["waf_weaker"]], ["wafRemediation", { wafRemediation: "captcha" }, { wafRemediation: "ban" }, []],
  ["wafBodyInspection", { wafBodyInspection: true }, { wafBodyInspection: false }, ["waf_weaker"]], ["wafBodyInspection", { wafBodyInspection: false }, { wafBodyInspection: true }, []],
  ["wafParanoiaLevel", { wafParanoiaLevel: 3 }, { wafParanoiaLevel: 2 }, ["waf_weaker"]], ["wafParanoiaLevel", { wafParanoiaLevel: 2 }, { wafParanoiaLevel: 3 }, []],
  ["wafParanoiaLevel", { wafParanoiaLevel: null }, { wafParanoiaLevel: 1 }, ["waf_weaker"]], ["wafParanoiaLevel", { wafParanoiaLevel: null }, { wafParanoiaLevel: 2 }, []],
  ["wafParanoiaLevel", { wafParanoiaLevel: 3 }, { wafParanoiaLevel: null }, ["waf_weaker"]], ["wafParanoiaLevel", { wafParanoiaLevel: 2 }, { wafParanoiaLevel: null }, []],
  ["wafDisabledCategories", { wafDisabledCategories: ["php"] }, { wafDisabledCategories: ["java"] }, ["waf_weaker"]], ["wafDisabledCategories", { wafDisabledCategories: ["php", "java"] }, { wafDisabledCategories: ["java"] }, []],
  ["wafAnomalyThreshold", { wafAnomalyThreshold: null }, { wafAnomalyThreshold: 6 }, ["waf_weaker"]], ["wafAnomalyThreshold", { wafAnomalyThreshold: null }, { wafAnomalyThreshold: 5 }, []],
  ["wafAnomalyThreshold", { wafAnomalyThreshold: 4 }, { wafAnomalyThreshold: null }, ["waf_weaker"]], ["wafAnomalyThreshold", { wafAnomalyThreshold: 10 }, { wafAnomalyThreshold: null }, []],
  ["headerPreset", { headerPreset: "strict" }, { headerPreset: "custom" }, ["waf_weaker"]], ["headerPreset", { headerPreset: "custom" }, { headerPreset: "basic" }, ["waf_weaker"]], ["headerPreset", { headerPreset: "basic" }, { headerPreset: "strict" }, []],
  ["accessListId", { accessListId: 1 }, { accessListId: null }, ["access_opened"]], ["accessListId", { accessListId: 1 }, { accessListId: 2 }, ["access_opened"]], ["accessListId", { accessListId: null }, { accessListId: 2 }, []],
  ["geoMode", { geoMode: "allow" }, { geoMode: "off" }, ["access_opened"]], ["geoMode", { geoMode: "allow" }, { geoMode: "deny" }, ["access_opened"]], ["geoMode", { geoMode: "off" }, { geoMode: "allow" }, []],
  ["geoCountries", { geoMode: "allow", geoCountries: ["TW"] }, { geoMode: "allow", geoCountries: ["TW", "JP"] }, ["access_opened"]], ["geoCountries", { geoMode: "deny", geoCountries: ["TW", "JP"] }, { geoMode: "deny", geoCountries: ["TW"] }, ["access_opened"]],
  ["geoCountries", { geoMode: "allow", geoCountries: ["TW", "JP"] }, { geoMode: "allow", geoCountries: ["JP", "TW"] }, []], ["geoCountries", { geoMode: "off", geoCountries: [] }, { geoMode: "allow", geoCountries: ["TW"] }, []],
  ["allowedSources", { allowedSources: ["10.0.0.0/8"] }, { allowedSources: [] }, ["access_opened"]], ["allowedSources", { allowedSources: ["10.0.0.0/8"] }, { allowedSources: ["10.0.0.0/8", "192.0.2.1"] }, ["access_opened"]],
  ["allowedSources", { allowedSources: [] }, { allowedSources: ["10.0.0.0/8"] }, []],
  ["rateLimitPreset", { rateLimitPreset: "strict" }, { rateLimitPreset: "standard" }, ["access_opened"]], ["rateLimitPreset", { rateLimitPreset: "relaxed" }, { rateLimitPreset: "off" }, ["access_opened"]], ["rateLimitPreset", { rateLimitPreset: "relaxed" }, { rateLimitPreset: "strict" }, []],
  ["crowdsecBans", { crowdsecBans: true }, { crowdsecBans: false }, ["access_opened"]], ["crowdsecBans", { crowdsecBans: false }, { crowdsecBans: true }, []],
  ["certificateId", { certificateId: 1 }, { certificateId: null }, ["encryption_weaker"]], ["certificateId", { certificateId: 1 }, { certificateId: 2 }, []], ["certificateId", { certificateId: null }, { certificateId: 2 }, []],
  ["sslForced", { sslForced: true }, { sslForced: false }, ["encryption_weaker"]], ["sslForced", { sslForced: false }, { sslForced: true }, []],
  ["hstsEnabled", { hstsEnabled: true }, { hstsEnabled: false }, ["encryption_weaker"]], ["hstsEnabled", { hstsEnabled: false }, { hstsEnabled: true }, []],
  ["hstsSubdomains", { hstsSubdomains: true }, { hstsSubdomains: false }, ["encryption_weaker"]], ["hstsPreload", {}, {}, []],
  ["forwardScheme", {}, {}, ["destination_changed"]], ["forwardHost", {}, {}, ["destination_changed"]], ["forwardPort", {}, {}, ["destination_changed"]], ["forwardDomainName", {}, {}, ["destination_changed"]],
  ["forwardingHost", {}, {}, ["destination_changed"]], ["forwardingPort", {}, {}, ["destination_changed"]], ["forwardHttpCode", {}, {}, []], ["preservePath", {}, {}, []],
  ["locations", { locations: [location] }, { locations: [{ ...location, forwardPort: 81 }] }, ["destination_changed"]], ["locations", { locations: [] }, { locations: [location] }, ["destination_changed"]],
  ["locations", { locations: [location] }, { locations: [] }, ["destination_changed"]], ["locations", { locations: [{ ...location, advancedConfig: "x" }] }, { locations: [] }, ["deletes", "destination_changed"]],
  ["locations", { locations: [location, { ...location, path: "/b" }] }, { locations: [{ ...location, path: "/b" }, location] }, []],
  ["domainNames", { domainNames: ["a.test"] }, { domainNames: ["a.test", "b.test"] }, ["service_exposed"]], ["domainNames", { domainNames: ["a.test", "b.test"] }, { domainNames: ["a.test"] }, ["service_stopped"]],
  ["domainNames", { domainNames: ["a.test"] }, { domainNames: ["b.test"] }, ["service_exposed", "service_stopped"]], ["domainNames", { domainNames: ["a.test", "b.test"] }, { domainNames: ["b.test", "a.test"] }, []],
  ["enabled", { enabled: false }, { enabled: true }, ["service_exposed"]], ["enabled", { enabled: true }, { enabled: false }, ["service_stopped"]],
  ["incomingPort", {}, {}, ["service_exposed", "service_stopped"]], ["tcpForwarding", { tcpForwarding: false }, { tcpForwarding: true }, ["service_exposed"]], ["udpForwarding", { udpForwarding: true }, { udpForwarding: false }, ["service_stopped"]],
  ["http3", {}, {}, []], ["cachingEnabled", {}, {}, []], ["allowWebsocketUpgrade", {}, {}, []],
];

test("each host field has its risk only in the direction that weakens it", () => {
  for (const [name, before, after, risks] of cases) expect([name, before, after, hostFieldRisks(name, before, after, 2)]).toEqual([name, before, after, risks]);
});

test("an exclusion weakens the WAF; one for the whole site turns it off", () => {
  expect(exclusionRisk({ kind: "path", value: "/" })).toBe("waf_off");
  for (const exclusion of [{ kind: "path", value: "/api" }, { kind: "rule_id", value: "942100" }, { kind: "rule_name", value: "crowdsecurity/vpatch-git-config" }, { kind: "target", ruleId: null, target: "ARGS:q" }] as const) expect(exclusionRisk(exclusion)).toBe("waf_weaker");
});

test("settings are risky only when they are lowered or switched off", () => {
  const strong: SettingValues = { paranoiaLevel: 2, appsecFailureAction: "deny", appsecBodyLimitBytes: 2_000_000, logs: { enabled: true, retentionDays: 30, maxTotalMiB: 1024 }, autoApply: { hubRules: true, geoip: true, cloudflare: true, ipsRules: true } };
  const weak: SettingValues = { paranoiaLevel: 1, appsecFailureAction: "passthrough", appsecBodyLimitBytes: 1_000_000, logs: { enabled: false, retentionDays: 7, maxTotalMiB: 512 }, autoApply: { hubRules: false, geoip: false, cloudflare: false, ipsRules: false } };
  const risks: [ProposalFieldName, ProposalRisk][] = [["paranoiaLevel", "waf_weaker"], ["appsecFailureAction", "fail_open"], ["appsecBodyLimitBytes", "waf_weaker"], ["logEnabled", "logs_reduced"], ["logRetentionDays", "logs_reduced"],
    ["logMaxTotalMiB", "logs_reduced"], ["autoUpdateHubRules", "updates_off"], ["autoUpdateGeoip", "updates_off"], ["autoUpdateCloudflare", "updates_off"], ["autoUpdateIpsRules", "updates_off"]];
  for (const [name, risk] of risks) { expect(settingRisk(name, strong, weak)).toBe(risk); expect(settingRisk(name, weak, strong)).toBeNull(); expect(settingRisk(name, strong, strong)).toBeNull(); }
});

test("collected risks are unique and in the order of the contract", () => {
  expect(collectRisks(["ban_lifted", null, "deletes", "ban_lifted", "waf_off"])).toEqual(["deletes", "waf_off", "ban_lifted"]);
});
