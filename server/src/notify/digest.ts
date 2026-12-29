import { z } from "@npc/shared";
import type { Channel, Event } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { EventBus } from "../events/bus";
import type { Channels } from "./channels";
import type { NotifyClock } from "./common";
import { atomic } from "./common";
import type { Outbox } from "./outbox";
import type { RenderOptions } from "./render";
import { renderDigest, severityRank } from "./render";
import { nextDigestTime } from "./time";

export function createDigests(deps: { db: DatabaseConnection; channels: Channels; events: EventBus; outbox: Outbox; clock: NotifyClock;
  renderOptions: () => RenderOptions; zone?: string }) {
  const checked = new Map<number, { at: string; hour: number }>();
  let closed = false; let cancelTimer = () => {};
  const previous = (channel: Channel) => z.object({ at: z.string().nullable() }).parse(deps.db.query(
    "SELECT MAX(period_end) AS at FROM digests WHERE channel_id = ?", [channel.id])[0]).at ?? channel.createdAt;
  function next(channel: Channel): Date {
    const memory = checked.get(channel.id);
    const after = memory?.hour === channel.digestHour ? memory.at : previous(channel);
    return nextDigestTime(channel, new Date(after), deps.zone);
  }
  function assemble(channelId: number) {
    const channel = deps.channels.get(channelId); if (!channel.enabled) return null;
    return atomic(deps.db, () => {
      const pending = z.array(z.object({ id: z.number(), event_id: z.number() })).parse(deps.db.query(`SELECT id, event_id FROM outbox
        WHERE channel_id = ? AND status = 'queued' AND json_extract(payload, '$.kind') = 'pending' ORDER BY id`, [channelId]));
      const events = pending.map((row) => deps.events.get(row.event_id)).filter((event): event is Event => event !== null);
      if (!events.length) return null;
      const at = deps.clock.now().toISOString();
      deps.db.execute("INSERT INTO digests(channel_id, period_start, period_end, event_ids, created_at) VALUES (?, ?, ?, ?, ?)",
        [channelId, previous(channel), at, JSON.stringify(events.map((event) => event.id)), at]);
      const id = z.object({ id: z.number() }).parse(deps.db.query("SELECT last_insert_rowid() AS id")[0]).id;
      deps.db.execute(`UPDATE outbox SET digest_id = ?, payload = '{"kind":"digest-member"}' WHERE channel_id = ?
        AND status = 'queued' AND json_extract(payload, '$.kind') = 'pending'`, [id, channelId]);
      const severity = events.reduce((best, event) => severityRank(event.severity) > severityRank(best) ? event.severity : best, events[0]?.severity ?? "low");
      return deps.outbox.enqueueDigest(channelId, id, renderDigest(events, deps.renderOptions()), severity);
    });
  }
  function refresh() {
    if (closed) return;
    cancelTimer(); const channels = deps.channels.list().items.filter((channel) => channel.enabled);
    const times = channels.map((channel) => next(channel).getTime());
    if (times.length) cancelTimer = deps.clock.timer(runDue, Math.max(0, Math.min(...times) - deps.clock.now().getTime()));
  }
  function runDue() {
    if (closed) return;
    const at = deps.clock.now();
    for (const channel of deps.channels.list().items) {
      if (!channel.enabled || next(channel).getTime() > at.getTime()) continue;
      assemble(channel.id); checked.set(channel.id, { at: at.toISOString(), hour: channel.digestHour });
    }
    refresh();
  }
  refresh();
  return { assemble, refresh, runDue,
    nextAt() {
      const times = deps.channels.list().items.filter((channel) => channel.enabled).map((channel) => next(channel).getTime());
      return times.length ? new Date(Math.min(...times)).toISOString() : null;
    },
    stop() { closed = true; cancelTimer(); },
  };
}
