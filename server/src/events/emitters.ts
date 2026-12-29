import type { Certificate, HealthError, HealthKind } from "@npc/shared";
import { notificationText } from "@npc/shared";
import type { Logger } from "../adapters/logger";
import type { EventBus, EventInput } from "./bus";

export const eventText = (value: string, max = 500): string => value.replace(/\p{C}/gu, "").slice(0, max);
const errorText = (error: unknown) => eventText(error instanceof Error ? error.message : String(error));
type CertificateIdentity = Pick<Certificate, "id" | "name"> & Partial<Pick<Certificate, "domainNames">>;
type UserIdentity = { id: number; email: string };
const certificateData = (certificate: CertificateIdentity) => ({ certificateId: certificate.id,
  name: eventText(certificate.name, 100), domainNames: (certificate.domainNames ?? []).slice(0, 20).map((name) => eventText(name, 253)) });
const userData = (user: UserIdentity) => ({ userId: user.id, email: eventText(user.email, 254) });

export function emitSafely(events: EventBus | undefined, logger: Logger, build: () => EventInput | undefined): boolean {
  if (!events) return false;
  try { const input = build(); if (!input) return false; events.emit(input); return true; }
  catch { logger.error("Event emission failed"); }
  return false;
}

export function configApplyFailed(generation: number | null, trigger: string, error: unknown): EventInput {
  const reason = errorText(error);
  return { type: "config_apply_failed", severity: "high", subject: "nginx", title: "nginx configuration apply failed",
    body: reason, data: { generation, trigger: eventText(trigger, 256), error: reason } };
}
export function configRolledBack(generation: number | null, trigger: string, error: unknown): EventInput {
  const reason = errorText(error);
  return { type: "config_rolled_back", severity: "high", subject: "nginx", title: "nginx configuration rolled back",
    body: reason, data: { generation, trigger: eventText(trigger, 256), error: reason } };
}
export function configDrift(files: readonly string[]): EventInput {
  const paths = files.slice(0, 20).map((path) => eventText(path, 200));
  return { type: "config_drift", severity: "high", subject: "nginx", title: "nginx configuration drift detected",
    body: eventText(paths.join(", "), 4000), data: { files: paths, total: files.length } };
}

export function createSupervisorRestart(now: () => number = Date.now) {
  const windows = new Map<string, { count: number; times: number[] }>();
  return (process: "nginx" | "crowdsec", exitCode: number | null, restarts: number): EventInput => {
    const at = now(), previous = windows.get(process);
    const times = previous && restarts > previous.count ? previous.times.filter((time) => time >= at - 600_000 && time <= at) : [];
    times.push(at);
    windows.set(process, { count: restarts, times: times.slice(-3) });
    const severity = times.length >= 3 ? "critical" : "high";
    return { type: "supervisor_restart", severity, subject: process, title: `${process} restarted${severity === "critical" ? " (crash loop)" : ""}`,
      body: `${process} restarted after exit ${exitCode ?? "unknown"}; ${restarts} total restarts.`,
      data: { process, exitCode, restarts, crashLoop: severity === "critical", windowMinutes: 10 } };
  };
}
export const supervisorRestart = createSupervisorRestart();

export function certificateRenewalFailed(certificate: CertificateIdentity, error: unknown): EventInput {
  const data = certificateData(certificate), reason = errorText(error);
  return { type: "certificate_renewal_failed", severity: "high", subject: String(certificate.id),
    title: eventText(`Certificate renewal failed: ${data.name}`, 200), body: reason, data: { ...data, error: reason } };
}
export function certificateExpiring(certificate: CertificateIdentity, daysLeft: number): EventInput {
  const data = certificateData(certificate);
  return { type: "certificate_expiring", severity: daysLeft < 1 ? "critical" : "high", subject: String(certificate.id),
    title: eventText(`Certificate expiring: ${data.name}`, 200), body: `Certificate expires in ${Math.ceil(daysLeft)} days.`, data: { ...data, daysLeft } };
}
export function loginFailedBurst(email: string, address: string): EventInput {
  const data = { email: eventText(email, 254), address: eventText(address, 100) };
  return { type: "login_failed_burst", severity: "high", subject: data.email, title: "Login lockout triggered",
    body: eventText(`Failed login burst for ${data.email} from ${data.address}.`), data };
}
export function loginNewAdminIp(user: UserIdentity, address: string): EventInput {
  const data = { ...userData(user), address: eventText(address, 100) };
  return { type: "login_new_admin_ip", severity: "high", subject: String(user.id), title: "Admin login from a new address",
    body: eventText(`${data.email} signed in from ${data.address}, unseen for this user in 30 days.`), data };
}
export function secondFactorDisabled(user: UserIdentity): EventInput {
  const data = userData(user);
  return { type: "second_factor_disabled", severity: "high", subject: String(user.id), title: "Second factor disabled",
    body: `${data.email} disabled TOTP.`, data };
}
export function integrityCheckFailed(result: string | readonly string[]): EventInput {
  const details = eventText(typeof result === "string" ? result : result.slice(0, 20).join("; "), 4000);
  return { type: "integrity_check_failed", severity: "critical", subject: "database", title: "Database integrity check failed",
    body: details, data: { result: details } };
}

interface CheckedHost { kind: HealthKind; id: number; name: string }
const hostData = (host: CheckedHost, target: string) => ({ kind: host.kind, hostId: host.id, name: eventText(host.name, 253), target: eventText(target, 800) });
const hostTitle = (host: CheckedHost) => host.kind === "stream" ? `Stream port ${host.name}` : host.name;
export function hostDown(host: CheckedHost, target: string, failure: { error: HealthError; httpStatus: number | null; failures: number; since: Date }): EventInput {
  const { error, httpStatus, failures, since } = failure;
  return { type: "host_down", severity: "critical", subject: `${host.kind}:${host.id}:${since.getTime()}`, title: eventText(`${hostTitle(host)} is not responding`, 200),
    body: eventText(`${failures} health checks in a row failed: ${error}${httpStatus === null ? "" : ` ${httpStatus}`}.`),
    data: { ...hostData(host, target), error, httpStatus, failures, since: since.toISOString() } };
}
export function hostRecovered(host: CheckedHost, target: string, downSince: string, recoveredAt: Date): EventInput {
  const downSeconds = Math.max(0, Math.round((recoveredAt.getTime() - Date.parse(downSince)) / 1000));
  return { type: "host_recovered", severity: "low", subject: `${host.kind}:${host.id}:${Date.parse(downSince)}`, title: eventText(`${hostTitle(host)} is back`, 200),
    body: `Down for ${downSeconds} seconds.`, data: { ...hostData(host, target), downSeconds, since: downSince, recoveredAt: recoveredAt.toISOString() } };
}

export interface WafSummary {
  since: string; until: string; blocksPerHost: { host: string; blocks: number }[];
  topBannedSources: { source: string; decisions: number }[]; newDecisions: number; truncated: boolean; totalAlerts: number;
}
export function wafDigest(summary: WafSummary): EventInput {
  const blocksPerHost = summary.blocksPerHost.slice(0, 20).map((row) => ({ host: eventText(row.host, 253), blocks: row.blocks }));
  const topBannedSources = summary.topBannedSources.slice(0, 10).map((row) => ({ source: eventText(row.source, 100), decisions: row.decisions }));
  const data = { since: eventText(summary.since, 100), until: eventText(summary.until, 100), blocksPerHost, topBannedSources,
    newDecisions: summary.newDecisions, truncated: summary.truncated, totalAlerts: summary.totalAlerts };
  return { type: "waf_digest", severity: "low", subject: "waf", title: "Daily WAF / IPS summary",
    body: eventText(`${summary.newDecisions} new decisions. Blocks per host: ${blocksPerHost.map((row) => `${row.host}: ${row.blocks}`).join(", ") || "none"}. Top banned sources: ${topBannedSources.map((row) => `${row.source}: ${row.decisions}`).join(", ") || "none"}.` +
      (summary.truncated ? `\n${notificationText.wafDigestTruncated(summary.totalAlerts, "en")}` : ""), 4000), data };
}
