import type { Logger } from "../adapters/logger";
import type { Cscli } from "../crowdsec/cscli";
import { CscliOutputLimitError } from "../crowdsec/cscli";
import type { EventBus } from "./bus";
import { emitSafely, eventText, wafDigest } from "./emitters";
import type { WafSummary } from "./emitters";

const DAY = 86_400_000;
export interface DigestClock {
  setTimeout(callback: () => void, delay: number): unknown;
  clearTimeout(timer: unknown): void;
}

export function createWafDigest(deps: {
  cscli: Pick<Cscli, "alertsQuery" | "alertsCount" | "decisionsRaw">;
  settings: { read(): { notifications: { wafDigest: boolean } } };
  events?: EventBus; logger: Logger; now: () => Date; clock?: DigestClock;
}) {
  const clock: DigestClock = deps.clock ?? {
    setTimeout(callback, delay) { const timer = setTimeout(callback, delay); timer.unref(); return timer; },
    clearTimeout(timer) { clearTimeout(timer as ReturnType<typeof setTimeout>); },
  };
  let timer: unknown, running = false, pending: Promise<void> | undefined;
  let lastDay: string | undefined;
  const collect = async (since: Date): Promise<WafSummary> => {
    const until = deps.now();
    if (!Number.isFinite(since.getTime()) || since > until) throw new Error("Invalid WAF digest period");
    const summary: WafSummary = { since: since.toISOString(), until: until.toISOString(), blocksPerHost: [], topBannedSources: [], newDecisions: 0,
      truncated: false, totalAlerts: 0 };
    if (!deps.settings.read().notifications.wafDigest) return summary;
    const sinceSeconds = Math.max(1, Math.ceil((until.getTime() - since.getTime()) / 1000));
    const [alerts, decisions] = await Promise.all([
      deps.cscli.alertsQuery({ limit: 2000, sinceSeconds }).catch((error: unknown) => {
        if (!(error instanceof CscliOutputLimitError)) throw error;
        summary.truncated = true;
        return deps.cscli.alertsQuery({ limit: 500, sinceSeconds }).catch((retry: unknown) => {
          if (!(retry instanceof CscliOutputLimitError)) throw retry;
          return [];
        });
      }), deps.cscli.decisionsRaw({ sinceSeconds }),
    ]);
    summary.truncated ||= alerts.length === 2000;
    if (summary.truncated) summary.totalAlerts = await deps.cscli.alertsCount({ sinceSeconds });
    const inPeriod = (stamp: string | undefined) => {
      const at = Date.parse(stamp ?? "");
      return at >= since.getTime() && at < until.getTime();
    };
    const blocks = new Map<string, number>(), sources = new Map<string, number>();
    const seenAlerts = new Set<number>(), seenDecisions = new Set<number>();
    for (const alert of alerts) {
      if (seenAlerts.has(alert.id) || !inPeriod(alert.created_at ?? alert.start_at)) continue;
      seenAlerts.add(alert.id);
      const metadata = [...(alert.meta ?? []), ...(alert.events?.flatMap((event) => event.meta) ?? [])];
      const hosts = new Set(metadata.filter((item) => item.key === "target_fqdn").flatMap((item) => {
        let values: string[] = [item.value];
        try {
          const parsed: unknown = JSON.parse(item.value);
          if (Array.isArray(parsed)) values = parsed.filter((value): value is string => typeof value === "string");
        } catch { }
        return values.map((host) => eventText(host, 253).toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "")).filter(Boolean);
      }));
      for (const host of hosts) blocks.set(host, (blocks.get(host) ?? 0) + 1);
    }
    if (!summary.truncated) summary.totalAlerts = seenAlerts.size;
    for (const decision of decisions) {
      if (seenDecisions.has(decision.id) || decision.simulated) continue;
      seenDecisions.add(decision.id); summary.newDecisions++;
      if (decision.type !== "ban") continue;
      const source = eventText(decision.value, 100);
      sources.set(source, (sources.get(source) ?? 0) + 1);
    }
    summary.blocksPerHost = [...blocks].map(([host, count]) => ({ host, blocks: count }))
      .sort((a, b) => b.blocks - a.blocks || a.host.localeCompare(b.host)).slice(0, 20);
    summary.topBannedSources = [...sources].map(([source, count]) => ({ source, decisions: count }))
      .sort((a, b) => b.decisions - a.decisions || a.source.localeCompare(b.source)).slice(0, 10);
    return summary;
  };
  const check = (): Promise<void> => {
    pending ??= (async () => {
      const now = deps.now(), day = now.toISOString().slice(0, 10);
      if (!running || !deps.events || lastDay === day || !deps.settings.read().notifications.wafDigest) return;
      if (deps.events.list({ page: 1, perPage: 1, type: "waf_digest", from: `${day}T00:00:00.000Z`, to: now.toISOString() }).total) { lastDay = day; return; }
      const summary = await collect(new Date(now.getTime() - DAY));
      if (!running || !deps.settings.read().notifications.wafDigest) return;
      if (emitSafely(deps.events, deps.logger, () => wafDigest(summary))) lastDay = day;
    })().catch(() => { deps.logger.error("WAF digest collection failed"); }).finally(() => { pending = undefined; });
    return pending;
  };
  const schedule = () => {
    if (!running) return;
    const now = deps.now().getTime();
    timer = clock.setTimeout(() => { void check().finally(schedule); }, DAY - (now % DAY));
  };
  return {
    collect, check,
    start() { if (running) return; running = true; schedule(); },
    async stop() { running = false; clock.clearTimeout(timer); await pending; },
  };
}
