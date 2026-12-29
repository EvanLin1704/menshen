import type { ProcessAdapter, ProcessResult, SpawnOptions } from "../adapters/spawn";

export interface CancellableProcesses {
  run(argv: readonly string[], options: SpawnOptions & { signal: AbortSignal }): Promise<ProcessResult>;
}

export function cancellableProcesses(processes: Pick<ProcessAdapter, "start">): CancellableProcesses {
  return { async run(argv, options) {
    const { signal, ...spawnOptions } = options;
    signal.throwIfAborted();
    const child = processes.start(argv, spawnOptions);
    let escalation: ReturnType<typeof setTimeout> | undefined;
    const abort = () => {
      child.kill("SIGTERM");
      escalation = setTimeout(() => child.kill("SIGKILL"), 2000);
    };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    try {
      const result = await child.exited;
      signal.throwIfAborted();
      return result;
    } finally {
      signal.removeEventListener("abort", abort);
      clearTimeout(escalation);
    }
  } };
}
