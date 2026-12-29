import { eventText, eventTypeLabel, notificationText, severityLabel } from "@npc/shared";
import type { Language } from "@npc/shared";
import type { Event, EventType, Severity } from "@npc/shared";
/* eslint-disable security/detect-object-injection -- Computed keys are closed EventType/Severity enums from the shared schemas, never arbitrary input keys. */

export interface Rendered { subject: string; text: string; html: string }
export const escapeHtml = (value: string): string => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
const plain = (value: string, max: number) => Array.from(value.replace(/[^\P{C}\n\t]/gu, "")).slice(0, max).join("");
export interface RenderOptions { language?: Language; adminHost?: string | null; publicUrl?: string | null }
function instanceLink({ type, data }: Pick<Event, "type" | "data">, options: RenderOptions): string | null {
  const base = options.publicUrl ?? (options.adminHost ? `https://${options.adminHost}` : null);
  if (!base) return null;
  try {
    const url = new URL(base);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || base.length > 512) return null;
    url.pathname = ["advisory", "release_available", "source_failed", "source_recovered"].includes(type) ? "/updates" :
      type === "host_down" || type === "host_recovered" ? data.kind === "stream" ? "/hosts/streams" : "/hosts/proxy" : "/notifications";
    url.search = ""; url.hash = ""; return url.href;
  } catch { return null; }
}
function eventRenderer(type: EventType) {
  return (event: Event, options: RenderOptions): Rendered => {
    const lang = options.language ?? "zh-TW";
    const translated = eventText(type, event.data, lang, { title: event.title, body: event.body });
    const title = plain(translated.title, 200).replace(/[\r\n\t]/g, " ");
    const body = plain(translated.body, 1800);
    const label = eventTypeLabel(type, lang), severity = severityLabel(event.severity, lang);
    const url = instanceLink(event, options);
    return {
      subject: `${notificationText.subjectPrefix(lang)} ${severity} ${title}`,
      text: [`${label} (${severity})`, title, body, ...(url ? [`${notificationText.openInstance(lang)}: ${url}`] : [])].filter(Boolean).join("\n"),
      html: [`<b>${escapeHtml(label)}</b> (${escapeHtml(severity)})`, `<code>${escapeHtml(title)}</code>`,
        ...(body ? [`<code>${escapeHtml(body)}</code>`] : []),
        ...(url ? [`<a href="${escapeHtml(url)}">${escapeHtml(notificationText.openInstance(lang))}</a>`] : [])].join("\n"),
    };
  };
}
export const renderers: Record<EventType, (event: Event, options: RenderOptions) => Rendered> = {
  advisory: eventRenderer("advisory"), release_available: eventRenderer("release_available"), hub_rules_updated: eventRenderer("hub_rules_updated"),
  certificate_renewal_failed: eventRenderer("certificate_renewal_failed"), certificate_expiring: eventRenderer("certificate_expiring"),
  config_apply_failed: eventRenderer("config_apply_failed"), config_rolled_back: eventRenderer("config_rolled_back"), config_drift: eventRenderer("config_drift"),
  supervisor_restart: eventRenderer("supervisor_restart"), waf_digest: eventRenderer("waf_digest"), login_failed_burst: eventRenderer("login_failed_burst"),
  login_new_admin_ip: eventRenderer("login_new_admin_ip"), second_factor_disabled: eventRenderer("second_factor_disabled"), integrity_check_failed: eventRenderer("integrity_check_failed"),
  source_failed: eventRenderer("source_failed"), source_recovered: eventRenderer("source_recovered"), data_update_applied: eventRenderer("data_update_applied"),
  data_update_rolled_back: eventRenderer("data_update_rolled_back"), host_down: eventRenderer("host_down"), host_recovered: eventRenderer("host_recovered"), test: eventRenderer("test"),
};
export const renderEvent = (event: Event, options: RenderOptions = {}): Rendered => renderers[event.type](event, options);
export const severityRank = (severity: Severity): number => ({ low: 0, medium: 1, high: 2, critical: 3 })[severity];
export const deliverySeverity = (event: Pick<Event, "type" | "severity">): Severity => event.type === "host_recovered" ? "critical" : event.severity;
export function renderDigest(events: Event[], options: RenderOptions = {}): Rendered {
  const counts = new Map<EventType, number>();
  for (const event of events) counts.set(event.type, (counts.get(event.type) ?? 0) + 1);
  const lang = options.language ?? "zh-TW";
  const summary = [...counts].map(([type, count]) => notificationText.count(type, count, lang)).join("\n");
  const rendered = events.slice(0, 20).map((event) => renderEvent(event, options));
  const more = events.length > 20 ? `\n${notificationText.more(events.length - 20, lang)}` : "";
  const severity = events.reduce<Severity>((best, event) => severityRank(event.severity) > severityRank(best) ? event.severity : best, "low");
  return { subject: `${notificationText.subjectPrefix(lang)} ${severityLabel(severity, lang)} ${notificationText.dailyDigest(lang)}`, text: `${summary}\n\n${rendered.map((item) => item.text).join("\n\n")}${more}`,
    html: `<b>${escapeHtml(notificationText.dailyDigest(lang))}</b>\n${escapeHtml(summary)}\n\n${rendered.map((item) => item.html).join("\n\n")}${escapeHtml(more)}` };
}
