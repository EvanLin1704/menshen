import { expect, test } from "bun:test";
import { join } from "node:path";
import { NginxSupervisor } from "./nginx";
import { createLogger } from "../adapters/logger";
import type { ChildProcess, ProcessAdapter, ProcessResult, SpawnOptions } from "../adapters/spawn";
import { createTestLayout } from "../testing/fixtures";

const paths = { nginxBinary: "/unused/nginx", nginxConfig: "/unused/nginx.conf" };
async function until(condition: () => boolean | Promise<boolean>, timeout = 2000): Promise<void> {
  const deadline = performance.now() + timeout;
  while (!await condition()) {
    if (performance.now() > deadline) throw new Error("Timed out waiting for child state");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

test("unexpected real child exits restart with exponential backoff capped at the configured maximum", async () => {
  const backoffs: number[] = [];
  const logger = createLogger("test", (line) => {
    const record = JSON.parse(line) as { backoffMs?: number };
    if (record.backoffMs !== undefined) backoffs.push(record.backoffMs);
  });
  const supervisor = new NginxSupervisor({ paths, logger, argv: [process.execPath, "-e", "process.exit(1)"],
    backoffMs: 10, backoffCapMs: 40 });
  supervisor.start();
  expect(supervisor.status().pid).toBeGreaterThan(0);
  expect(supervisor.status().since).toBeString();
  try {
    await until(() => backoffs.length >= 4);
    expect(backoffs.slice(0, 4)).toEqual([10, 20, 40, 40]);
    expect(supervisor.status().restarts).toBeGreaterThanOrEqual(3);
    expect(supervisor.status().lastExitCode).toBe(1);
  } finally { await supervisor.stop(); }
  const restarts = supervisor.status().restarts;
  await new Promise((resolve) => setTimeout(resolve, 60));
  expect(supervisor.status().restarts).toBe(restarts);
});

test("stop escalates past ignored SIGQUIT to SIGTERM without restarting", async () => {
  const fixture = createTestLayout();
  const marker = join(fixture.config.runDir, "ready");
  const supervisor = new NginxSupervisor({ paths, logger: createLogger("test", () => {}),
    argv: [process.execPath, "-e", 'process.on("SIGQUIT",()=>{});require("node:fs").writeFileSync(process.argv[1],"ready");setInterval(()=>{},1000)', marker],
    termAfterMs: 50, killAfterMs: 150 });
  supervisor.start();
  try {
    await until(() => { try { return fixture.files.readText(marker) === "ready"; } catch { return false; } });
    const started = performance.now();
    await supervisor.stop();
    expect(performance.now() - started).toBeGreaterThanOrEqual(40);
    expect(performance.now() - started).toBeLessThan(1000);
    expect(supervisor.status().running).toBe(false);
    expect(supervisor.status().restarts).toBe(0);
  } finally { await supervisor.stop(); fixture.cleanup(); }
});

test("nginx inherits output; reload commands use default capture and signal only after validation", async () => {
  const signals: NodeJS.Signals[] = [];
  let finish!: (result: ProcessResult) => void;
  const result: ProcessResult = { exitCode: 0, durationMs: 1, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false };
  const child: ChildProcess = { pid: 123, exited: new Promise((resolve) => { finish = resolve; }),
    kill(signal = "SIGTERM") { signals.push(signal); if (signal === "SIGQUIT") finish(result); } };
  const commands: string[][] = [];
  let code = 1;
  let startOptions: SpawnOptions | undefined;
  let runOptions: SpawnOptions | undefined;
  const processes: ProcessAdapter = {
    start: (_argv, options) => { startOptions = options; return child; },
    run: (argv, options) => { runOptions = options; commands.push([...argv]); return Promise.resolve({ ...result, exitCode: code }); },
  };
  const supervisor = new NginxSupervisor({ paths, processes, logger: createLogger("test", () => {}) });
  supervisor.start();
  expect(startOptions).toEqual({ env: { TZ: "UTC" }, stdio: "inherit" });
  expect(await supervisor.reload()).toBe(false);
  expect(signals).toEqual([]);
  code = 0;
  expect(await supervisor.reload()).toBe(true);
  expect(signals).toEqual(["SIGHUP"]);
  expect(commands[0]).toEqual([paths.nginxBinary, "-t", "-c", paths.nginxConfig]);
  expect(runOptions).toEqual({ env: { TZ: "UTC" }, timeoutMs: 5000 });
  await supervisor.stop();
});

test("beforeStart runs before every start, including restarts, and its failure does not block the start", async () => {
  const order: string[] = [];
  const result: ProcessResult = { exitCode: 1, durationMs: 1, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false };
  const processes: ProcessAdapter = {
    start: () => { order.push("start"); return { pid: 123, exited: Promise.resolve(result), kill() {} }; },
    run: () => Promise.resolve(result),
  };
  const supervisor = new NginxSupervisor({ paths, processes, logger: createLogger("test", () => {}), backoffMs: 1, backoffCapMs: 1,
    beforeStart: () => { order.push("before"); if (order.length === 3) throw new Error("stale socket removal failed"); } });
  supervisor.start();
  try {
    await until(() => supervisor.status().restarts >= 2);
  } finally { await supervisor.stop(); }
  expect(order.slice(0, 6)).toEqual(["before", "start", "before", "start", "before", "start"]);
  expect(supervisor.status().lastExitCode).toBe(1);
});
