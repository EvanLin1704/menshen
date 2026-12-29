import { CheckResultSchema } from "@npc/shared";
import type { CheckResult, UpdatesSettings } from "@npc/shared";
import type { EventBus, EventInput } from "../events/bus";
import type { Logger } from "../adapters/logger";
import { exclusive } from "../security/common";
import { ApiError } from "../hosts/http";
import { acceptsPrerelease, advisoryStatus, isNewer } from "./matching";
import { plain } from "./extractors/common";
import { poll, SourceCache } from "./poll";
import { forComponent, sourceComponent, sources } from "./sources";
import type { Source } from "./sources";
import type { IntelStore } from "./store";
import type { Package, Shipped } from "./inventory";
import { cancellable, SourceError } from "./request";
import type { Requester } from "./request";

export interface Clock { now(): Date; random(): number; setTimer(callback: () => void, delay: number): { unref(): unknown }; clearTimer(timer: { unref(): unknown }): void;
  sleep(delay: number, signal: AbortSignal): Promise<void> }
export const systemClock: Clock = {
  now: () => new Date(), random: Math.random, setTimer: (callback, delay) => setTimeout(callback, delay),
  clearTimer: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
  sleep: (delay, signal) => new Promise((resolve, reject) => {
    const abort = () => { clearTimeout(timer); signal.removeEventListener("abort", abort); reject(new Error("Check cancelled")); };
    const timer = setTimeout(() => { signal.removeEventListener("abort", abort); resolve(); }, delay);
    signal.addEventListener("abort", abort, { once: true }); if (signal.aborted) abort();
  }),
};
export function interval(hours: number, failures: number, random: number): number {
  const jitter = .8 + Math.max(0, Math.min(1, random)) * .4;
  const base = failures === 0 ? hours * 3600000 : failures === 1 ? 15 * 60000 : Math.min(24 * 3600000, 3600000 * 2 ** Math.min(failures - 2, 5));
  return base * jitter;
}
function failureText(error: unknown, source: Source): string {
  if (!(error instanceof SourceError)) return "Source request failed";
  switch (error.kind) {
    case "http": return error.rateLimited ? source.repo ? "GitHub API rate limit exhausted (store a token under Updates → Policy)" : "Rate limited by the source" : `HTTP ${error.status} from the source`;
    case "timeout": return "Request timed out";
    case "network": return "Network or DNS failure";
    case "validation": return "Response validation failed";
    case "cancelled": return "Check cancelled";
  }
}
export function createScheduler(deps: { store: IntelStore; events: Pick<EventBus, "emit">; logger: Pick<Logger, "warn" | "info">; settings: () => UpdatesSettings;
  credentials: () => { githubToken: string | null; nvdKey: string | null }; shipped: () => Shipped[]; packages: () => Package[];
  request: Requester; clock?: Clock; sources?: (settings: UpdatesSettings) => Source[]; onError?: () => void }) {
  const clock = deps.clock ?? systemClock;
  let timer: ReturnType<Clock["setTimer"]> | undefined, active: AbortController | undefined;
  let running = false, stopped = false, started = false, lastNvdAt = -Infinity;
  let work: Promise<CheckResult> | undefined;
  let settingsInterval: number | undefined;
  let configured: Source[] = [];
  const all = () => {
    if (running) return configured;
    const settings = deps.settings();
    const definitions = deps.sources?.(settings) ?? sources(clock.now(), settings.manifestUrl, deps.shipped());
    deps.store.syncSources(definitions);
    if (settingsInterval !== undefined && settingsInterval !== settings.checkEveryHours) for (const row of deps.store.sources()) {
      if (row.lastCheckedAt && row.lastStatus !== "failed") deps.store.saveSource({ ...row, nextCheckAt: new Date(Date.parse(row.lastCheckedAt) + interval(settings.checkEveryHours, row.consecutiveFailures, clock.random())).toISOString() });
    }
    settingsInterval = settings.checkEveryHours;
    configured = definitions;
    return definitions;
  };
  const perform = exclusive(async (name?: string, dueOnly = false): Promise<CheckResult> => {
    if (stopped) throw new ApiError(409, "conflict", "Update checks are stopped");
    const definitions = all();
    if (name && !definitions.some((source) => source.name === name)) throw new ApiError(404, "not_found", "Source not found");
    running = true; active = new AbortController();
    const signal = active.signal, startedAt = clock.now().toISOString();
    const results: CheckResult["results"] = [];
    try {
      const shipped = deps.shipped();
      const packages = deps.packages();
      const versions = new Map(shipped.map((item) => [item.component, item.version]));
      deps.store.refreshAdvisories(versions, packages); deps.store.refreshReleases(versions);
      for (const source of definitions.filter((source) => !name || source.name === name)) {
        if (signal.aborted) break;
        const row = deps.store.source(source.name); if (!row) throw new Error("Source row missing");
        if (dueOnly && row.nextCheckAt && Date.parse(row.nextCheckAt) > clock.now().getTime()) continue;
        const settings = deps.settings();
        try {
          const credentials = deps.credentials();
          const run = () => poll({ source, row, cache: deps.store.cache(`source.${source.name}`, SourceCache) ?? {}, shipped,
            packages: source.kind === "osv" ? packages : [], now: () => clock.now(), request: deps.request, signal, ...credentials,
            nvdWait: async () => {
              const delay = (credentials.nvdKey ? 600 : 6000) - (clock.now().getTime() - lastNvdAt);
              if (delay > 0) await clock.sleep(delay, signal);
              signal.throwIfAborted(); lastNvdAt = clock.now().getTime();
            } });
          const extracted = await run().catch(async (error: unknown) => {
            if (!(error instanceof SourceError) || !["timeout", "network"].includes(error.kind) || signal.aborted) throw error;
            await clock.sleep(2000, signal);
            signal.throwIfAborted();
            return run();
          });
          signal.throwIfAborted();
          const events: EventInput[] = [];
          let releases = 0, advisories = 0;
          deps.store.transaction(() => {
            for (const release of extracted.releases ?? []) for (const item of shipped.filter((item) => sourceComponent(item.component) === release.component &&
              (source.kind !== "alpine_apkindex" || forComponent(item.component, [source]).length > 0))) {
              if (!acceptsPrerelease(item.component, item.version, release.version, release.prerelease)) continue;
              const result = deps.store.upsertRelease({ component: item.component, version: release.version, publishedAt: release.publishedAt, url: release.url }, item.version); releases++;
              if (result.fresh) events.push({ type: "release_available", severity: "low", subject: item.component,
                title: plain(`${item.component} ${release.version} available`, 200), body: plain(`This image ships ${item.version}. ${release.url ?? ""}`, 4000), data: { component: item.component, version: release.version, currentVersion: item.version } });
            }
            const matches = extracted.matches ?? (extracted.advisories ?? []).flatMap((finding) => shipped.filter((item) => sourceComponent(item.component) === finding.component)
              .map((item) => ({ finding: { ...finding, component: item.component }, version: item.version })));
            const selected = new Map<string, typeof matches[number]>();
            const incomparable = new Set<string>();
            for (const match of matches) {
              if (advisoryStatus(match.finding.component, match.version, match.finding.ranges) === null) {
                const key = `${match.finding.id}:${match.finding.component}`;
                if (!incomparable.has(key)) deps.logger.info("Advisory version not comparable", { id: match.finding.id, component: match.finding.component });
                incomparable.add(key);
                continue;
              }
              const old = selected.get(match.finding.id);
              if (!old || advisoryStatus(old.finding.component, old.version, old.finding.ranges) !== "open") selected.set(match.finding.id, match);
            }
            for (const { finding, version } of selected.values()) {
              const result = deps.store.upsertAdvisory(finding, version, matches.filter((match) => match.finding.id === finding.id)); if (!result) continue; advisories++;
              if (result.fresh) events.push({ type: "advisory", severity: result.item.severity, subject: result.item.id,
                title: plain(`${result.item.id}: ${result.item.component}`, 200), body: plain(result.item.summary, 4000), data: { id: result.item.id, component: result.item.component, summary: plain(result.item.summary, 4000), version, fixedVersion: result.item.fixedVersion } });
            }
            if (extracted.changed?.length) events.push({ type: "hub_rules_updated", subject: "hub", severity: extracted.vpatches?.length ? "high" : "low",
              title: "CrowdSec hub rules updated", body: plain(extracted.changed.join(", "), 4000), data: { count: extracted.changed.length, added: extracted.added?.length ?? 0, vpatches: (extracted.vpatches ?? []).slice(0, 50), cveRules: (extracted.vpatches ?? []).slice(0, 10), cveRuleCount: extracted.vpatches?.length ?? 0, changed: extracted.changed.slice(0, 10) } });
            if (row.consecutiveFailures >= 3) events.push({ type: "source_recovered", severity: "low", subject: source.name, title: plain(`${source.name} recovered`, 200), data: { source: source.name } });
            deps.store.setCache(`source.${source.name}`, extracted.cache);
            deps.store.saveSource({ ...row, ...{ etag: extracted.reply.etag, lastModified: extracted.reply.lastModified }, lastCheckedAt: clock.now().toISOString(),
              nextCheckAt: new Date(clock.now().getTime() + (source.kind === "cloudflare" ? 7 * 86400000 * (.8 + .4 * clock.random()) : interval(settings.checkEveryHours, 0, clock.random()))).toISOString(),
              lastStatus: extracted.status === "skipped" ? row.lastStatus : extracted.status, lastError: null, consecutiveFailures: 0 });
          });
          const releaseEvents = new Map<string, EventInput>();
          for (const event of events) {
            if (event.type !== "release_available") { deps.events.emit(event); continue; }
            const component = event.subject ?? "";
            const old = releaseEvents.get(component), oldVersion = old?.data?.version, nextVersion = event.data?.version;
            if (!old || (typeof oldVersion === "string" && typeof nextVersion === "string" && isNewer(component, oldVersion, nextVersion))) releaseEvents.set(component, event);
          }
          for (const event of releaseEvents.values()) deps.events.emit(event);
          results.push({ name: source.name, status: extracted.status, releases, advisories, error: null });
        } catch (cause) {
          deps.logger.warn("Update source check failed", { source: source.name, kind: signal.aborted ? "cancelled" : cause instanceof SourceError ? cause.kind : "unknown",
            status: cause instanceof SourceError ? cause.status : undefined });
          if (signal.aborted) { results.push({ name: source.name, status: "skipped", releases: 0, advisories: 0, error: "Check cancelled" }); break; }
          const rateLimited = cause instanceof SourceError && cause.rateLimited;
          const failures = row.consecutiveFailures + (rateLimited ? 0 : 1);
          const error = failureText(cause, source);
          const delay = rateLimited ? (cause.retryAfterMs ?? 60000) + clock.random() * 5 * 60000 : interval(settings.checkEveryHours, failures, clock.random());
          deps.store.saveSource({ ...row, lastStatus: "failed", lastError: error, consecutiveFailures: failures, lastCheckedAt: clock.now().toISOString(),
            nextCheckAt: new Date(clock.now().getTime() + delay).toISOString() });
          if (!rateLimited && failures === 3) deps.events.emit({ type: "source_failed", severity: "medium", subject: source.name, title: plain(`${source.name} failed three checks`, 200), body: error, data: { source: source.name, error } });
          results.push({ name: source.name, status: "failed", releases: 0, advisories: 0, error });
        }
      }
      return CheckResultSchema.parse({ startedAt, finishedAt: clock.now().toISOString(), results });
    } finally { running = false; active = undefined; }
  });
  const check = (name?: string, dueOnly = false) => {
    const promise = perform(name, dueOnly);
    if (!work) { work = promise; void promise.finally(() => { if (work === promise) work = undefined; }).catch(() => {}); }
    return promise;
  };
  const arm = (delay: number) => {
    timer = clock.setTimer(() => {
      timer = undefined;
      void check(undefined, true).catch(() => { if (!stopped) deps.onError?.(); }).finally(() => { if (!stopped) arm(60000); });
    }, delay); timer.unref();
  };
  return { check, definitions: all, get running() { return running; },
    start() { if (started) return; started = true; stopped = false; all(); arm(60000 + clock.random() * 60000); },
    stop() { stopped = true; started = false; if (timer) clock.clearTimer(timer); timer = undefined; active?.abort();
      return work ? cancellable(work.then(() => {}), AbortSignal.timeout(1900)).catch(() => {}) : Promise.resolve(); },
  };
}
export type IntelScheduler = ReturnType<typeof createScheduler>;
