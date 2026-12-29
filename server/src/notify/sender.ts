import type { Channel } from "@npc/shared";
import type { Channels } from "./channels";
import type { NotifyClock } from "./common";
import { abortable, DeliveryError } from "./common";
import type { MessagePayload, Outbox } from "./outbox";
import { MessagePayloadSchema } from "./outbox";

export type Deliver = (channel: Channel, secret: string | null, payload: MessagePayload, signal: AbortSignal) => Promise<void>;
export function createSender(deps: { outbox: Outbox; channels: Channels; clock: NotifyClock; deliver: Deliver }) {
  const workers = new Map<number, Promise<void>>();
  const controllers = new Map<number, AbortController>();
  let closed = false, scheduled = false;
  let cancelRetry = () => {};
  let cancelPrune = () => {};
  async function drain(channelId: number) {
    while (!closed) {
      const row = deps.outbox.next(channelId); if (!row) return;
      if (deps.outbox.exhausted(row)) { deps.outbox.failed(row.id, new DeliveryError("Notification retry limit reached")); continue; }
      const abort = new AbortController(); controllers.set(channelId, abort);
      deps.outbox.begin(row.id);
      try {
        const payload = MessagePayloadSchema.parse(JSON.parse(row.payload) as unknown);
        await abortable(deps.deliver(deps.channels.get(channelId), deps.channels.secret(channelId), payload, abort.signal), abort.signal);
        try { deps.outbox.sent(row.id); } catch { }
      } catch (error) {
        try { deps.outbox.failed(row.id, error); } catch { }
      } finally { controllers.delete(channelId); }
    }
  }
  function pump() {
    scheduled = false; if (closed) return;
    cancelRetry();
    for (const id of deps.outbox.dueChannels()) {
      if (workers.has(id)) continue;
      const task = Promise.resolve().then(() => drain(id)).catch(() => {
      }).finally(() => { workers.delete(id); wake(); });
      workers.set(id, task);
    }
    const next = deps.outbox.nextAt([...workers.keys()]);
    if (next) cancelRetry = deps.clock.timer(wake, Math.max(0, next.getTime() - deps.clock.now().getTime()));
  }
  function wake() {
    if (closed || scheduled) return; scheduled = true; queueMicrotask(pump);
  }
  const unsubscribe = deps.outbox.subscribe(wake);
  function prune() {
    if (closed) return;
    deps.outbox.prune(); cancelPrune = deps.clock.timer(prune, 86400000);
  }
  prune(); wake();
  return { wake,
    async stop(graceMs = 1900) {
      if (closed) return;
      closed = true; unsubscribe(); cancelRetry(); cancelPrune();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const active = Promise.allSettled([...workers.values()]);
      await Promise.race([active, new Promise<void>((resolve) => { timer = setTimeout(resolve, graceMs); })]);
      if (timer) clearTimeout(timer);
      for (const controller of controllers.values()) controller.abort();
      await active;
    },
  };
}
export type Sender = ReturnType<typeof createSender>;
