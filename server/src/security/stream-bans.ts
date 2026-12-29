import type { Logger } from "../adapters/logger";
import type { Cscli } from "../crowdsec/cscli";
import type { ConfigEngine } from "../nginx/engine";
import { renderStreamBans } from "../nginx/render/stream-bans";

export interface StreamBansTimer { unref(): unknown }
export interface StreamBansClock {
  now(): number;
  setTimeout(callback: () => void, ms: number): StreamBansTimer;
  clearTimeout(timer: StreamBansTimer): void;
}
const realClock: StreamBansClock = {
  now: Date.now, setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
};
const MINUTE = 60_000;

export function createStreamBansRefresher(deps: {
  active: () => boolean; cscli: Pick<Cscli, "decisionsRaw">; engine: Pick<ConfigEngine, "applyStreamBans">;
  logger: Logger; clock?: StreamBansClock;
}) {
  const clock = deps.clock ?? realClock, abort = new AbortController();
  let started = false, stopped = false, outage = false, capWarning = false, retryImmediate = false;
  let timer: StreamBansTimer | undefined, running: Promise<void> = Promise.resolve();
  let lastApplied = -Infinity;
  const clear = () => { if (timer) clock.clearTimeout(timer); timer = undefined; };
  const active = () => started && !stopped && deps.active();
  const schedule = () => {
    clear();
    if (!active()) return;
    timer = clock.setTimeout(() => { timer = undefined; void refresh(false); }, MINUTE);
    timer.unref();
  };
  const sample = async (immediate: boolean) => {
    try {
      if (!active()) return;
      const rows = await deps.cscli.decisionsRaw({ type: "ban" }, abort.signal);
      if (!active()) return;
      const rendered = renderStreamBans(rows);
      if (rendered.capped && !capWarning) deps.logger.warn("Stream bans exceed 50000 entries; keeping newest decisions");
      capWarning = rendered.capped;
      if (immediate || retryImmediate || clock.now() - lastApplied >= 5 * MINUTE) {
        if (await deps.engine.applyStreamBans(rendered.content)) lastApplied = clock.now();
        retryImmediate = false;
      }
      outage = false;
    } catch {
      retryImmediate ||= immediate;
      if (!stopped && !outage) { deps.logger.warn("Stream bans refresh unavailable; retrying next minute"); outage = true; }
    } finally { schedule(); }
  };
  const refresh = (immediate = true): Promise<void> => {
    clear();
    if (!started || stopped) return Promise.resolve();
    running = running.then(() => sample(immediate));
    return running;
  };
  return {
    refresh,
    start() { if (started || stopped) return running; started = true; return refresh(); },
    async stop() { stopped = true; clear(); abort.abort(); await running; },
  };
}
