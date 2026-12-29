import type { Channel, Event, NotificationsSettings } from "@npc/shared";
import type { Channels } from "./channels";
import type { Outbox } from "./outbox";
import type { RenderOptions } from "./render";
import { deliverySeverity, renderEvent, severityRank } from "./render";
import { quietEnd } from "./time";

export function globallyEnabled(event: Event, settings: NotificationsSettings): boolean {
  if (event.type === "waf_digest") return settings.wafDigest;
  if (event.type === "login_failed_burst" || event.type === "login_new_admin_ip") return settings.loginAnomalies;
  return true;
}
export function deliveryPlan(channel: Channel, event: Event, now: Date, zone?: string): { kind: "off" | "digest" | "immediate"; at: Date } {
  const route = channel.routing[event.type], severity = deliverySeverity(event);
  if (!channel.enabled || route === "off" || severityRank(severity) < severityRank(channel.threshold)) return { kind: "off", at: now };
  let kind = route;
  if (event.type === "advisory" && route === "immediate" && severityRank(severity) < severityRank("high")) kind = "digest";
  if (event.type === "hub_rules_updated" && route === "digest" && (event.data.newCvePatches === true ||
    (Array.isArray(event.data.cveRules) && event.data.cveRules.length > 0))) kind = "immediate";
  return { kind, at: kind === "immediate" && severity !== "critical" ? quietEnd(channel, now, zone) ?? now : now };
}
export function createRouting(deps: { channels: Channels; outbox: Outbox; now: () => Date; settings: () => NotificationsSettings;
  renderOptions: () => RenderOptions; zone?: string }) {
  return (event: Event, fresh: boolean) => {
    if (!fresh || event.type === "test" || !globallyEnabled(event, deps.settings())) return;
    for (const channel of deps.channels.list().items) {
      const plan = deliveryPlan(channel, event, deps.now(), deps.zone);
      if (plan.kind === "digest") deps.outbox.markDigest(channel.id, event);
      else if (plan.kind === "immediate") deps.outbox.enqueue(channel.id, event, renderEvent(event, deps.renderOptions()), plan.at);
    }
  };
}
