import { mcpFindingText } from "@npc/shared";
import type { Certificate, Language, McpFinding, Severity, WafCategoryKey, WafExclusion, WafMode } from "@npc/shared";
import type { Finding } from "./schemas";

export const EXPIRY_DAYS = 14;
export const UPSTREAM_ERROR_MINIMUM = 5;
const dayMs = 86400000;
export type ReviewCertificate = Pick<Certificate, "id" | "name" | "status" | "notAfter">;
export interface ReviewHost {
  kind: "proxy" | "redirection" | "dead" | "stream"; id: number; name: string; enabled: boolean; certificateId: number | null; sslForced: boolean; hstsEnabled: boolean;
  wafMode: WafMode | null; disabledCategories: readonly WafCategoryKey[]; exclusions: readonly WafExclusion[]; upstreamErrors: number; accessListId: number | null;
}
export interface ReviewSystem {
  accessLists: readonly { id: number; name: string }[]; usedAccessLists: ReadonlySet<number>; channelsEnabled: number; adminHostEnabled: boolean;
  advisories: readonly { component: string; severity: Severity }[]; accessLogEnabled: boolean; hubAutoUpdate: boolean; tuningApplied: boolean;
}
export interface ReviewFacts { hosts: readonly ReviewHost[]; certificates: readonly ReviewCertificate[]; system: ReviewSystem | null; now: number }

const ranks: readonly Severity[] = ["critical", "high", "medium", "low"];
export function daysLeft(notAfter: string, now: number): number { return Math.floor((Date.parse(notAfter) - now) / dayMs); }

export function reviewConfiguration(facts: ReviewFacts, lang: Language): Finding[] {
  const findings: Finding[] = [];
  const add = (code: Finding["code"], severity: Severity, subject: Finding["subject"], finding: McpFinding) => findings.push({ code, severity, subject, ...mcpFindingText(finding, lang) });
  for (const host of facts.hosts) {
    const subject = { type: host.kind, id: host.id, name: host.name };
    if (!host.enabled) { add("host_disabled", "low", subject, { code: "host_disabled" }); continue; }
    if (host.kind === "proxy" || host.kind === "redirection") {
      if (host.certificateId === null) add("certificate_missing", host.kind === "proxy" ? "high" : "low", subject, { code: "certificate_missing" });
      else if (!host.sslForced) add("https_redirect_missing", "medium", subject, { code: "https_redirect_missing" });
      else if (!host.hstsEnabled) add("hsts_off", "low", subject, { code: "hsts_off" });
    }
    if (host.kind !== "proxy") continue;
    if (host.wafMode === "off") add("waf_off", "high", subject, { code: "waf_off" });
    else {
      if (host.wafMode === "detect") add("waf_detect_only", "medium", subject, { code: "waf_detect_only" });
      for (const exclusion of host.exclusions) {
        if (exclusion.kind === "path" && exclusion.value === "/") add("wide_exclusion", "high", subject, { code: "exclusion_path" });
        else if (exclusion.kind === "target" && exclusion.ruleId === null) add("wide_exclusion", "low", subject, { code: "exclusion_parameter", target: exclusion.target });
      }
      if (host.disabledCategories.length) add("wide_exclusion", "medium", subject, { code: "exclusion_categories", categories: [...host.disabledCategories] });
    }
    if (host.upstreamErrors >= UPSTREAM_ERROR_MINIMUM) add("upstream_errors", "high", subject, { code: "upstream_errors", count: host.upstreamErrors });
  }
  for (const certificate of facts.certificates) {
    const subject = { type: "certificate" as const, id: certificate.id, name: certificate.name };
    if (certificate.status === "failed") add("certificate_failed", "high", subject, { code: "certificate_failed" });
    if (certificate.notAfter === null) continue;
    const days = daysLeft(certificate.notAfter, facts.now);
    if (days < EXPIRY_DAYS) add("certificate_expiring", days < 0 ? "critical" : days < 3 ? "high" : "medium", subject, { code: "certificate_expiring", days });
  }
  const system = facts.system;
  if (system) {
    const subject = { type: "system" as const, id: null, name: null };
    for (const list of system.accessLists) if (!system.usedAccessLists.has(list.id)) add("access_list_unused", "low", { type: "access_list", id: list.id, name: list.name }, { code: "access_list_unused" });
    if (system.channelsEnabled === 0) add("notification_channel_missing", "medium", subject, { code: "notification_channel_missing" });
    if (!system.adminHostEnabled) add("admin_without_https", "medium", subject, { code: "admin_without_https" });
    if (!system.accessLogEnabled) add("access_log_off", "medium", subject, { code: "access_log_off" });
    if (!system.hubAutoUpdate) add("rule_updates_off", "medium", subject, { code: "rule_updates_off" });
    if (!system.tuningApplied) add("waf_tuning_not_applied", "high", subject, { code: "waf_tuning_not_applied" });
    const worst = ranks.find((severity) => system.advisories.some((advisory) => advisory.severity === severity));
    if (worst) add("advisories_open", worst, subject, { code: "advisories_open", count: system.advisories.length,
      components: [...new Set(system.advisories.map((advisory) => advisory.component))].sort().slice(0, 10) });
  }
  return findings.sort((a, b) => ranks.indexOf(a.severity) - ranks.indexOf(b.severity));
}
