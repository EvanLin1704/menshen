import { isAbsolute } from "node:path";

export interface SpawnOptions {
  env: Readonly<Record<string, string>>;
  cwd?: string;
  maxOutputBytes?: number;
  timeoutMs?: number;
  stdio?: "capture" | "inherit";
}

export interface ProcessResult {
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

export interface ChildProcess {
  readonly pid: number;
  readonly exited: Promise<ProcessResult>;
  kill(signal?: NodeJS.Signals): void;
}

export interface ProcessAdapter {
  run(argv: readonly string[], options: SpawnOptions): Promise<ProcessResult>;
  start(argv: readonly string[], options: SpawnOptions): ChildProcess;
}

async function capture(stream: AsyncIterable<unknown> | undefined, cap: number) {
  if (!stream) return { text: "", truncated: false };
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  for await (const value of stream) {
    if (!(value instanceof Uint8Array)) throw new TypeError("Expected byte output from child");
    const remaining = Math.max(0, cap - size);
    if (value.byteLength > remaining) truncated = true;
    if (remaining > 0) {
      const chunk = value.slice(0, remaining);
      chunks.push(chunk);
      size += chunk.byteLength;
    }
  }
  return { text: Buffer.concat(chunks).toString("utf8"), truncated };
}

function validateArgv(argv: unknown): asserts argv is readonly string[] {
  if (!Array.isArray(argv) || typeof argv[0] !== "string" || !isAbsolute(argv[0]) ||
    !argv.every((arg: unknown) => typeof arg === "string" && !arg.includes("\0"))) {
    throw new TypeError("argv must be an array of strings starting with an absolute executable path");
  }
}

export function start(argv: readonly string[], options: SpawnOptions): ChildProcess {
  validateArgv(argv);
  const cap = options.maxOutputBytes ?? 65_536;
  if (!Number.isSafeInteger(cap) || cap < 0) throw new TypeError("Invalid output size cap");
  if (!options.env || Object.values(options.env).some((value) => typeof value !== "string")) {
    throw new TypeError("An explicit string environment is required");
  }
  if (options.timeoutMs !== undefined && (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) {
    throw new TypeError("Invalid process timeout");
  }
  const since = performance.now();
  const output = options.stdio === "inherit" ? "inherit" : "pipe";
  const child = Bun.spawn([...argv], {
    env: { ...options.env },
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    stdin: "ignore", stdout: output, stderr: output, detached: true,
  });
  const kill = (signal: NodeJS.Signals = "SIGTERM") => {
    try { process.kill(-child.pid, signal); } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ESRCH")) throw error;
    }
  };
  const stdout = capture(child.stdout, cap);
  const stderr = capture(child.stderr, cap);
  const timer = options.timeoutMs === undefined ? undefined :
    setTimeout(() => kill("SIGKILL"), options.timeoutMs);
  const exited = (async (): Promise<ProcessResult> => {
    try {
      const exitCode = await child.exited;
      kill("SIGKILL");
      const [out, err] = await Promise.all([stdout, stderr]);
      return { exitCode, durationMs: performance.now() - since, stdout: out.text, stderr: err.text,
        stdoutTruncated: out.truncated, stderrTruncated: err.truncated };
    } finally {
      clearTimeout(timer);
    }
  })();
  return { pid: child.pid, exited, kill: (signal = "SIGTERM") => child.kill(signal) };
}

export async function run(argv: readonly string[], options: SpawnOptions): Promise<ProcessResult> {
  return start(argv, options).exited;
}
