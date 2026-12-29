import { randomUUID } from "node:crypto";
import { ChannelTestResultSchema, NotificationsStatusSchema, z } from "@npc/shared";
import type { Settings } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SecretBox } from "../adapters/secrets";
import type { Logger } from "../adapters/logger";
import type { EventBus } from "../events/bus";
import { createEventBus } from "../events/bus";
import type { Fetch } from "../security/common";
import { createChannels } from "./channels";
import type { NotifyClock } from "./common";
import { notificationClock } from "./common";
import { createDigests } from "./digest";
import { createOutbox } from "./outbox";
import { renderEvent } from "./render";
import { createRouting } from "./routing";
import { createSender } from "./sender";
import type { Deliver } from "./sender";
import { createEmailSender } from "./senders/email";
import { severityRecipients } from "./senders/email";
import type { TransportFactory } from "./senders/email";
import { createTelegramSender } from "./senders/telegram";
export { registerNotifications } from "./routes";

export interface NotifyDependencies {
  db: DatabaseConnection; secrets: SecretBox; now: () => Date; logger: Logger; settings: { read(): Settings };
  events?: EventBus; fetch?: Fetch; clock?: NotifyClock; transportFactory?: TransportFactory; deliver?: Deliver; publicUrl?: string; zone?: string;
}
export function createNotifyArea(deps: NotifyDependencies) {
  const clock = deps.clock ?? notificationClock(deps.now);
  const events = deps.events ?? createEventBus(deps);
  const renderOptions = () => {
    const settings = deps.settings.read();
    return { language: settings.general.language, adminHost: settings.security.adminHost.domainName, publicUrl: deps.publicUrl ?? null };
  };
  const outbox = createOutbox({ db: deps.db, clock });
  let refresh = () => {};
  const channels = createChannels({ ...deps, settings: () => deps.settings.read().notifications, changed: () => { refresh(); outbox.wake(); } });
  const routing = createRouting({ channels, outbox, now: () => clock.now(), settings: () => deps.settings.read().notifications, renderOptions,
    ...(deps.zone === undefined ? {} : { zone: deps.zone }) });
  const unsubscribe = events.subscribe(routing);
  const telegram = createTelegramSender({ fetch: deps.fetch ?? fetch, clock });
  const email = createEmailSender(deps.transportFactory);
  const deliver: Deliver = deps.deliver ?? ((channel, secret, payload, signal) => channel.kind === "telegram" ?
    telegram(channel.config, secret, payload.rendered, signal) : email(channel.config, secret, payload.severity, payload.rendered, signal));
  const sender = createSender({ outbox, channels, clock, deliver });
  const digests = createDigests({ db: deps.db, channels, events, outbox, clock, renderOptions, ...(deps.zone === undefined ? {} : { zone: deps.zone }) });
  refresh = digests.refresh;
  return { channels, events, outbox, sender, digests,
    async test(id: number) {
      const channel = channels.get(id); const start = clock.now();
      const severity = channel.kind === "email" ? (["critical", "high", "medium", "low"] as const).find((value) => severityRecipients(channel.config, value).length) ?? "critical" : "critical";
      const event = events.emit({ type: "test", severity, subject: `${id}:${randomUUID()}`, title: "Notification channel test",
        body: "Menshen can deliver to this channel.", data: { channelId: id } });
      const row = outbox.enqueue(id, event, renderEvent(event, renderOptions()), start, true);
      const result = await outbox.waitForAttempt(row.id);
      const testedAt = clock.now().toISOString(); channels.tested(id, result.ok, testedAt);
      return ChannelTestResultSchema.parse({ ...result, testedAt, durationMs: Math.max(0, clock.now().getTime() - start.getTime()) });
    },
    status() {
      const all = channels.list().items;
      const row = z.object({ queued: z.number(), failed: z.number(), lastSentAt: z.string().nullable() }).parse(deps.db.query(`SELECT
        COALESCE(SUM(status = 'queued'), 0) AS queued, COALESCE(SUM(status = 'failed'), 0) AS failed, MAX(sent_at) AS lastSentAt FROM outbox`)[0]);
      const error = z.object({ last_error: z.string().nullable() }).optional().parse(deps.db.query("SELECT last_error FROM outbox WHERE last_error IS NOT NULL ORDER BY id DESC LIMIT 1")[0]);
      return NotificationsStatusSchema.parse({ ...row, channelsEnabled: all.filter((channel) => channel.enabled).length, channelsTotal: all.length,
        lastError: error?.last_error ?? null, nextDigestAt: digests.nextAt() });
    },
    async stop() { unsubscribe(); digests.stop(); await sender.stop(); },
  };
}
export type NotifyArea = ReturnType<typeof createNotifyArea>;
