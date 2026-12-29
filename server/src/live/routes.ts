import type { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import { LiveSnapshotSchema, LiveTickSchema } from "@npc/shared";
import type { AuthGuard } from "../auth";
import { noBody } from "../auth";
import { ApiError } from "../hosts/http";
import type { MetricsClock } from "../metrics/sampler";
import { liveClock } from "./feed";
import type { LiveFeed, LiveMessage } from "./feed";

export const LIVE_STREAM_LIMIT = 8, LIVE_STREAM_LIFETIME_MS = 5 * 60_000;
let streams = 0;

export function registerLive(app: Hono, feed: Pick<LiveFeed, "subscribe">, guard: AuthGuard,
  options: { clock?: MetricsClock; path?: string } = {}): void {
  const clock = options.clock ?? liveClock;
  app.get(options.path ?? "/security/live", guard("viewer"), async c => {
    await noBody(c);
    if (streams >= LIVE_STREAM_LIMIT) throw new ApiError(429, "rate_limited", "Too many live streams");
    streams++;
    const response = streamSSE(c, async stream => {
      const queue: LiveMessage[] = [];
      let done = false, wake: (() => void) | undefined, unsubscribe: (() => void) | undefined;
      const finish = () => {
        if (done) return;
        done = true; streams--; unsubscribe?.(); clock.clearTimeout(timer);
        c.req.raw.signal.removeEventListener("abort", abort);
        wake?.();
      };
      const abort = () => { finish(); stream.abort(); };
      const timer = clock.setTimeout(abort, LIVE_STREAM_LIFETIME_MS); timer.unref();
      stream.onAbort(finish);
      c.req.raw.signal.addEventListener("abort", abort, { once: true });
      try {
        if (c.req.raw.signal.aborted) { abort(); return; }
        unsubscribe = feed.subscribe(message => {
          if (done) return;
          if (queue.length >= 2) { abort(); return; }
          queue.push(message); wake?.(); wake = undefined;
        });
        if (done) { unsubscribe(); return; }
        await stream.write("retry: 3000\n\n");
        while (!done) {
          const message = queue.shift();
          if (!message) { await new Promise<void>(resolve => { wake = resolve; }); continue; }
          const data = message.event === "snapshot" ? LiveSnapshotSchema.parse(message.data) : LiveTickSchema.parse(message.data);
          await stream.writeSSE({ event: message.event, data: JSON.stringify(data) });
        }
      } catch {
        abort();
      } finally { finish(); }
    });
    response.headers.set("Cache-Control", "no-store");
    response.headers.set("X-Accel-Buffering", "no");
    return response;
  });
}
