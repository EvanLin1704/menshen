import { UpdatesSettingsSchema, SecuritySettingsSchema, IpsRulesUpdateSchema, RuleName, z } from "@npc/shared";
import type { SecurityAuditAction } from "@npc/shared";
import type { AuditService, Principal } from "../auth";
import type { Logger } from "../adapters/logger";
import type { EventBus, EventInput } from "../events/bus";
import { ApiError } from "../hosts/http";

const MINUTE = 60000;
const DAY = 24 * 60 * MINUTE;
export const jobLimits = { hub: 8 * MINUTE, geoip: 2 * MINUTE, cloudflare: 2 * MINUTE, ips: 5 * MINUTE } as const;
export const systemPrincipal = { kind: "system", role: "admin", label: "updates.auto_apply" } satisfies Principal;
export type Job = "hub" | "geoip" | "cloudflare" | "ips";
const Result = z.strictObject({ outcome: z.enum(["applied", "unchanged", "rolled_back", "failed"]),
  edition: z.string().regex(/^\d{4}-(?:0[1-9]|1[0-2])$/).optional(), changed: RuleName.array().max(10000).optional(), cveRules: RuleName.array().max(10000).optional(),
  running: z.boolean().optional(), count: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional(), updatedAt: z.iso.datetime().nullable().optional(),
  error: IpsRulesUpdateSchema.shape.error });
export type UpdateResult = z.infer<typeof Result>;
export function dataUpdateEvent(job: Job, result: UpdateResult): EventInput {
  const success = result.outcome === "applied";
  return { type: success ? "data_update_applied" : "data_update_rolled_back", subject: job,
    severity: success ? "low" : "high", title: `Automatic ${job} update ${success ? "applied" : "failed"}`,
    body: success ? job === "ips" ? `${result.count ?? 0} rules prepared.${result.running === false ? " IPS not running." : ""}` :
      `${job} data updated${result.edition ? ` to edition ${result.edition}` : ""}.` :
      result.outcome === "rolled_back" ? "Automatic update failed; previous data restored." : "Automatic update failed; check the active data before retrying.",
    data: { item: job, outcome: result.outcome, ...(result.edition ? { version: result.edition, edition: result.edition } : {}),
      ...(result.count !== undefined ? { count: result.count } : {}), ...(result.running !== undefined ? { running: result.running } : {}),
      ...(!success ? { reason: result.error ?? "Automatic update failed" } : {}) } };
}
export type UpdateOperations = Record<Job, (signal: AbortSignal) => Promise<UpdateResult>>;
export interface UpdatesClock {
  now(): Date;
  random(): number;
  setTimer(callback: () => void, delay: number): { unref(): unknown };
  clearTimer(timer: { unref(): unknown }): void;
}
export const updatesClock = (now: () => Date): UpdatesClock => ({
  now, random: Math.random, setTimer: (callback, delay) => setTimeout(callback, delay),
  clearTimer: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
});
const fraction = (value: number) => z.number().min(0).max(1).parse(value);
export const hubJitter = (random: number) => Math.round((fraction(random) * 2 - 1) * 15 * MINUTE);

export function nextHubTime(after: Date, hour: number, jitter: number): Date {
  z.number().int().min(0).max(23).parse(hour);
  z.number().int().min(-15 * MINUTE).max(15 * MINUTE).parse(jitter);
  for (let day = -1; day <= 3; day++) {
    const due = new Date(after.getFullYear(), after.getMonth(), after.getDate() + day, hour);
    due.setTime(due.getTime() + jitter);
    if (due.getTime() > after.getTime()) return due;
  }
  throw new Error("Cannot schedule hub update");
}

const Policy = z.object({ updates: UpdatesSettingsSchema, security: SecuritySettingsSchema });
type Policy = z.infer<typeof Policy>;
const enabled = (policy: Policy, job: Job, ips: boolean): boolean => {
  switch (job) {
    case "hub": return policy.updates.autoApply.hubRules;
    case "ips": return policy.updates.autoApply.ipsRules && ips;
    case "geoip": return policy.updates.autoApply.geoip && policy.security.geoip.enabled;
    case "cloudflare": return policy.updates.autoApply.cloudflare && policy.security.trustedProxies.cloudflare;
  }
};
const auditAction = (job: Job): SecurityAuditAction => `updates.auto_apply.${job}`;
interface JobState { job: Job; enabled: boolean; at: number }

export function createUpdatesScheduler(deps: {
  settings: { read(): unknown; onChange?: (listener: (sections: string[]) => void) => () => void };
  operations: UpdateOperations; events: Pick<EventBus, "emit">;
  audit: AuditService; logger: Logger; now: () => Date; clock?: UpdatesClock;
  onChange?: (listener: (sections: string[]) => void) => () => void; ipsEnabled?: () => boolean;
}) {
  const clock = deps.clock ?? updatesClock(deps.now);
  const ipsEnabled = deps.ipsEnabled ?? (() => true);
  const jobs: JobState[] = [];
  let timer: ReturnType<UpdatesClock["setTimer"]> | undefined;
  let running = false, bootAt = 0, hour = 4, jitter = 0;
  let policyAt = 0, unsubscribe: (() => void) | undefined;
  let active: { job: Job; controller: AbortController; deadline: number; work: Promise<void>; timedOut: boolean } | undefined;
  let draining = false;
  const log = (message: string, job?: Job) => { try { deps.logger.error(message, job ? { job } : undefined); } catch { } };
  const emit = (input: EventInput) => { try { deps.events.emit(input); } catch { log("Automatic update event could not be recorded"); } };
  const report = (job: Job, result: UpdateResult) => {
    try {
      deps.audit.record({ actor: systemPrincipal, action: auditAction(job), objectType: "updates",
        summary: `Automatic ${job} update ${result.outcome}`,
        diff: { item: job, outcome: result.outcome, ...(result.edition ? { edition: result.edition } : {}), changed: result.count ?? result.changed?.length ?? 0 } });
    } catch { log("Automatic update audit could not be recorded", job); }
    if (result.outcome === "unchanged") return;
    if (job === "hub" && result.outcome === "applied") emit({ type: "hub_rules_updated", subject: "hub",
      severity: result.cveRules?.length ? "high" : "low", title: "CrowdSec hub rules updated",
      body: (result.changed ?? []).slice(0, 50).join(", "), data: { item: job, updated: result.changed?.length ?? 0, count: result.changed?.length ?? 0, changed: (result.changed ?? []).slice(0, 20), cveRuleCount: result.cveRules?.length ?? 0,
        cveRules: (result.cveRules ?? []).slice(0, 50), newCvePatches: Boolean(result.cveRules?.length) } });
    const success = result.outcome === "applied";
    if (!success) log("Automatic data update failed", job);
    emit(dataUpdateEvent(job, result));
  };
  const recordCancelled = (job: Job) => {
    try {
      deps.audit.record({ actor: systemPrincipal, action: auditAction(job), objectType: "updates",
        summary: `Automatic ${job} update cancelled`, diff: { item: job, outcome: "cancelled", changed: 0 } });
    } catch { log("Automatic update audit could not be recorded", job); }
    try { deps.logger.info("Automatic update cancelled before completion; outcome not recorded", { job }); } catch { }
  };
  const scheduleHub = () => nextHubTime(clock.now(), hour, jitter).getTime();
  const sync = () => {
    policyAt = clock.now().getTime() + 10 * MINUTE;
    const policy = Policy.parse(deps.settings.read());
    const changedHour = hour !== policy.updates.hubHour;
    hour = policy.updates.hubHour;
    for (const state of jobs) {
      const on = enabled(policy, state.job, ipsEnabled());
      if (on && !state.enabled) state.at = (state.job === "hub" || state.job === "ips") ? scheduleHub() :
        state.job === "geoip" ? clock.now().getTime() + DAY : clock.now().getTime();
      if (on && changedHour && (state.job === "hub" || state.job === "ips")) state.at = scheduleHub();
      state.enabled = on;
      if (!on && active?.job === state.job) active.controller.abort();
    }
    return policy;
  };
  const arm = () => {
    if (timer) clock.clearTimer(timer);
    timer = undefined;
    if (!running) return;
    const now = clock.now().getTime();
    let due = policyAt;
    if (active) due = Math.min(due, active.deadline);
    else if (!draining) for (const state of jobs) if (state.enabled) due = Math.min(due, Math.max(bootAt, state.at));
    timer = clock.setTimer(tick, Math.max(0, due - now)); timer.unref();
  };
  const launch = (state: JobState) => {
    const controller = new AbortController();
    const deadline = clock.now().getTime() + jobLimits[state.job];
    let abort = () => {};
    const cancelled = new Promise<UpdateResult>((_resolve, reject) => {
      abort = () => reject(new Error("Automatic update cancelled"));
      controller.signal.addEventListener("abort", abort, { once: true });
    });
    draining = true;
    const operation = Promise.resolve().then(() => { controller.signal.throwIfAborted(); return deps.operations[state.job](controller.signal); });
    void operation.finally(() => { draining = false; if (running) arm(); }).catch(() => {});
    const work = Promise.race([operation, cancelled]).then((result) => report(state.job, Result.parse(result))).catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 409 && !controller.signal.aborted) {
        state.at = clock.now().getTime() + 10 * MINUTE;
        try { deps.logger.info("Automatic update skipped; operation busy, retry in ten minutes", { job: state.job }); } catch { }
      } else if (controller.signal.aborted && !(active?.controller === controller && active.timedOut)) recordCancelled(state.job);
      else report(state.job, { outcome: "failed" });
    }).finally(() => {
      controller.signal.removeEventListener("abort", abort);
      active = undefined; if (running) arm();
    });
    state.at = (state.job === "hub" || state.job === "ips") ? scheduleHub() : clock.now().getTime() + (state.job === "geoip" ? DAY : 7 * DAY);
    active = { job: state.job, controller, deadline, work, timedOut: false };
  };
  function tick() {
    timer = undefined;
    if (!running) return;
    try {
      const now = clock.now().getTime();
      if (active && now >= active.deadline) { active.timedOut = true; active.controller.abort(); }
      if (now >= policyAt) sync();
      if (!active && !draining && now >= bootAt) {
        const due = jobs.find((state) => state.enabled && state.at <= now);
        if (due) launch(due);
      }
    } catch { log("Automatic update policy could not be read"); }
    arm();
  }
  return {
    start() {
      if (running) return;
      running = true; bootAt = clock.now().getTime() + (2 + 3 * fraction(clock.random())) * MINUTE;
      jitter = hubJitter(clock.random());
      jobs.length = 0;
      try {
        const policy = sync();
        const now = clock.now().getTime();
        for (const job of ["hub", "geoip", "cloudflare", "ips"] as const) {
          const refreshed = policy.security.trustedProxies.cloudflareUpdatedAt;
          jobs.push({ job, enabled: enabled(policy, job, ipsEnabled()), at: (job === "hub" || job === "ips") ? scheduleHub() : job === "geoip" ? bootAt :
            Math.max(bootAt, refreshed ? Date.parse(refreshed) + 7 * DAY : now) });
        }
      } catch { log("Automatic update policy could not be read"); running = false; return; }
      const onChange = deps.onChange ?? deps.settings.onChange?.bind(deps.settings);
      unsubscribe = onChange?.((sections) => {
        if (!running || !sections.some((section) => section === "updates" || section === "security")) return;
        try { sync(); } catch { log("Automatic update policy could not be read"); }
        arm();
      });
      arm();
    },
    async stop() {
      running = false;
      unsubscribe?.(); unsubscribe = undefined;
      if (timer) clock.clearTimer(timer);
      timer = undefined;
      active?.controller.abort();
      await active?.work;
    },
    nextRunAt: () => jobs.map((state) => ({ job: state.job, at: running && state.enabled ? new Date(Math.max(bootAt, state.at)).toISOString() : null })),
  };
}
export type UpdatesScheduler = ReturnType<typeof createUpdatesScheduler>;
