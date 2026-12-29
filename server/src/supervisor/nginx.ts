import type { EventBus } from "../events/bus";
import { createSupervisorRestart, emitSafely } from "../events/emitters";
import * as spawn from "../adapters/spawn";
import type { ChildProcess, ProcessAdapter } from "../adapters/spawn";
import { createLogger } from "../adapters/logger";
import type { Logger } from "../adapters/logger";
import type { Config } from "../paths";

export interface NginxStatus {
  running: boolean;
  pid: number | null;
  restarts: number;
  lastExitCode: number | null;
  since: string | null;
}
export interface SupervisorOptions {
  paths: Pick<Config, "nginxBinary" | "nginxConfig">;
  processes?: ProcessAdapter;
  logger?: Logger;
  events?: EventBus;
  now?: () => number;
  argv?: readonly string[];
  backoffMs?: number;
  backoffCapMs?: number;
  termAfterMs?: number;
  killAfterMs?: number;
  beforeStart?: () => void;
}

export class NginxSupervisor {
  private child: ChildProcess | undefined;
  private pending: ReturnType<typeof setTimeout> | undefined;
  private stopping = false;
  private stopPromise: Promise<void> | undefined;
  private failures = 0;
  private state: NginxStatus = { running: false, pid: null, restarts: 0, lastExitCode: null, since: null };
  private readonly processes: ProcessAdapter;
  private readonly logger: Logger;
  private readonly restartEvent: ReturnType<typeof createSupervisorRestart>;

  constructor(private readonly options: SupervisorOptions) {
    this.restartEvent = createSupervisorRestart(options.now);
    this.processes = options.processes ?? spawn;
    this.logger = options.logger ?? createLogger("nginx");
  }

  start(): void {
    if (this.stopping || this.child || this.pending) return;
    const argv = this.options.argv ?? [this.options.paths.nginxBinary, "-c", this.options.paths.nginxConfig, "-g", "daemon off;"];
    try { this.options.beforeStart?.(); } catch (error) { this.logger.warn("nginx pre-start step failed", { error: String(error) }); }
    try {
      const child = this.processes.start(argv, { env: { TZ: "UTC" }, stdio: "inherit" });
      this.child = child;
      this.state = { ...this.state, running: true, pid: child.pid, since: new Date().toISOString() };
      this.logger.info("nginx started", { pid: child.pid, restarts: this.state.restarts });
      void child.exited.then((result) => {
        this.child = undefined;
        this.state = { ...this.state, running: false, pid: null, since: null, lastExitCode: result.exitCode };
        if (!this.stopping) this.scheduleRestart(result.exitCode);
      }).catch((error: unknown) => {
        this.child = undefined;
        this.state = { ...this.state, running: false, pid: null, since: null };
        this.logger.error("nginx observation failed", { error: String(error) });
        if (!this.stopping) this.scheduleRestart(null);
      });
    } catch (error) {
      this.logger.error("nginx start failed", { error: String(error) });
      this.scheduleRestart(null);
    }
  }

  private scheduleRestart(exitCode: number | null): void {
    const backoffMs = Math.min((this.options.backoffMs ?? 1000) * 2 ** Math.min(this.failures++, 30), this.options.backoffCapMs ?? 30_000);
    this.logger.warn("nginx exited; restart scheduled", { exitCode, backoffMs, restarts: this.state.restarts });
    this.pending = setTimeout(() => {
      this.pending = undefined;
      if (this.stopping) return;
      this.state.restarts++;
      emitSafely(this.options.events, this.logger, () => this.restartEvent("nginx", exitCode, this.state.restarts));
      this.start();
    }, backoffMs);
  }

  status(): NginxStatus { return { ...this.state }; }

  reopen(): boolean {
    if (!this.child || this.stopping) return false;
    this.child.kill("SIGUSR1");
    return true;
  }

  async reload(): Promise<boolean> {
    const child = this.child;
    if (!child || this.stopping) return false;
    const result = await this.processes.run([this.options.paths.nginxBinary, "-t", "-c", this.options.paths.nginxConfig],
      { env: { TZ: "UTC" }, timeoutMs: 5000 });
    if (result.exitCode !== 0) {
      this.logger.warn("nginx configuration rejected; reload skipped", { exitCode: result.exitCode });
      return false;
    }
    if (this.child !== child || this.stopping) return false;
    child.kill("SIGHUP");
    this.logger.info("nginx reload signalled", { pid: child.pid });
    return true;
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
    this.logger.info("nginx graceful stop", { pid: child.pid });
    child.kill("SIGQUIT");
    const term = setTimeout(() => child.kill("SIGTERM"), this.options.termAfterMs ?? 8000);
    const kill = setTimeout(() => child.kill("SIGKILL"), this.options.killAfterMs ?? 10_000);
    try { await child.exited; } finally { clearTimeout(term); clearTimeout(kill); }
  }
}
