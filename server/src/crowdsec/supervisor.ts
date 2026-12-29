import type { EventBus } from "../events/bus";
import { createSupervisorRestart, emitSafely } from "../events/emitters";
import * as spawn from "../adapters/spawn";
import type { ChildProcess, ProcessAdapter } from "../adapters/spawn";
import { createLogger } from "../adapters/logger";
import type { Logger } from "../adapters/logger";
import type { Config } from "../paths";

export interface CrowdsecStatus {
  running: boolean;
  pid: number | null;
  restarts: number;
  lastExitCode: number | null;
  since: string | null;
}
export interface SupervisorOptions {
  paths: Pick<Config, "crowdsecBinary" | "crowdsecDir">;
  processes?: ProcessAdapter;
  logger?: Logger;
  events?: EventBus;
  now?: () => number;
  argv?: readonly string[];
  backoffMs?: number;
  backoffCapMs?: number;
  termAfterMs?: number;
  killAfterMs?: number;
}

export class CrowdsecSupervisor {
  private child: ChildProcess | undefined;
  private pending: ReturnType<typeof setTimeout> | undefined;
  private stopping = false;
  private stopPromise: Promise<void> | undefined;
  private failures = 0;
  private state: CrowdsecStatus = { running: false, pid: null, restarts: 0, lastExitCode: null, since: null };
  private readonly processes: ProcessAdapter;
  private readonly logger: Logger;
  private readonly restartEvent: ReturnType<typeof createSupervisorRestart>;

  constructor(private readonly options: SupervisorOptions) {
    this.restartEvent = createSupervisorRestart(options.now);
    this.processes = options.processes ?? spawn;
    this.logger = options.logger ?? createLogger("crowdsec");
  }

  start(): void {
    if (this.stopping || this.child || this.pending) return;
    const argv = this.options.argv ?? [this.options.paths.crowdsecBinary, "-c", `${this.options.paths.crowdsecDir}/config.yaml`];
    try {
      const child = this.processes.start(argv, { env: { TZ: "UTC" }, stdio: "inherit" });
      this.child = child;
      this.state = { ...this.state, running: true, pid: child.pid, since: new Date().toISOString() };
      this.logger.info("crowdsec started", { pid: child.pid, restarts: this.state.restarts });
      void child.exited.then((result) => {
        this.child = undefined;
        this.state = { ...this.state, running: false, pid: null, since: null, lastExitCode: result.exitCode };
        if (!this.stopping) this.scheduleRestart(result.exitCode);
      }).catch((error: unknown) => {
        this.child = undefined;
        this.state = { ...this.state, running: false, pid: null, since: null };
        this.logger.error("crowdsec observation failed", { error: String(error) });
        if (!this.stopping) this.scheduleRestart(null);
      });
    } catch (error) {
      this.logger.error("crowdsec start failed", { error: String(error) });
      this.scheduleRestart(null);
    }
  }

  private scheduleRestart(exitCode: number | null): void {
    const backoffMs = Math.min((this.options.backoffMs ?? 1000) * 2 ** Math.min(this.failures++, 30), this.options.backoffCapMs ?? 30_000);
    this.logger.warn("crowdsec exited; restart scheduled", { exitCode, backoffMs, restarts: this.state.restarts });
    this.pending = setTimeout(() => {
      this.pending = undefined;
      if (this.stopping) return;
      this.state.restarts++;
      emitSafely(this.options.events, this.logger, () => this.restartEvent("crowdsec", exitCode, this.state.restarts));
      this.start();
    }, backoffMs);
  }

  status(): CrowdsecStatus { return { ...this.state }; }

  reload(): Promise<boolean> {
    if (!this.child || this.stopping) return Promise.resolve(false);
    this.child.kill("SIGHUP");
    this.logger.info("crowdsec reload signalled", { pid: this.child.pid });
    return Promise.resolve(true);
  }

  stop(): Promise<void> {
    this.stopPromise ??= this.stopOnce();
    return this.stopPromise;
  }

  private async stopOnce(): Promise<void> {
    this.stopping = true;
    clearTimeout(this.pending);
    this.pending = undefined;
    const child = this.child;
    if (!child) return;
    this.logger.info("crowdsec graceful stop", { pid: child.pid });
    child.kill("SIGTERM");
    const kill = setTimeout(() => child.kill("SIGKILL"), this.options.killAfterMs ?? 4000);
    try { await child.exited; } finally { clearTimeout(kill); }
  }
}
