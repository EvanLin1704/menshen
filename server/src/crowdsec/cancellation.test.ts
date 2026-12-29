import { expect, test } from "bun:test";
import { join } from "node:path";
import type { ChildProcess, ProcessAdapter, ProcessResult, SpawnOptions } from "../adapters/spawn";
import { createLogger } from "../adapters/logger";
import { createSecretBox } from "../adapters/secrets";
import { openDatabase } from "../adapters/sqlite";
import { createTestLayout } from "../testing/fixtures";
import { migrateCore } from "../main";
import { migrateNginx } from "../nginx/migration";
import { createHub } from "../security/hub";
import { createCscli, CscliAbortedError } from "./cscli";
import { cancellableProcesses } from "./process";
import { createCrowdsecArea } from "./area";

const result: ProcessResult = { exitCode: 0, stdout: "", stderr: "", durationMs: 0, stdoutTruncated: false, stderrTruncated: false };
const paths = { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" };
function hangingProcesses(onStart?: (argv: readonly string[], options: SpawnOptions) => ProcessResult | undefined, termExits = false) {
  const children: { argv: readonly string[]; signals: NodeJS.Signals[]; finish: () => void }[] = [];
  const processes: ProcessAdapter = {
    run(argv, options) { return this.start(argv, options).exited; },
    start(argv, options) {
      const immediate = onStart?.(argv, options);
      let finish!: (result: ProcessResult) => void;
      const exited = immediate ? Promise.resolve(immediate) : new Promise<ProcessResult>((resolve) => { finish = resolve; });
      const signals: NodeJS.Signals[] = [];
      children.push({ argv, signals, finish: () => finish(result) });
      const child: ChildProcess = { pid: 100 + children.length, exited, kill(signal = "SIGTERM") {
        signals.push(signal);
        if (signal === "SIGKILL" || (signal === "SIGTERM" && termExits)) finish({ ...result, exitCode: 143 });
      } };
      return child;
    },
  };
  return { processes, children };
}

test("every cscli command accepts an already-aborted signal without starting a child", async () => {
  const fake = hangingProcesses();
  const cscli = createCscli({ paths, processes: cancellableProcesses(fake.processes) });
  const signal = AbortSignal.abort("private cancellation reason");
  const commands = [() => cscli.decisionsRaw({}, signal), () => cscli.alertsRaw({ type: "ban" }, signal),
    () => cscli.alertsCount({ sinceSeconds: 86400 }, signal),
    () => cscli.decisionsAdd({ value: "198.51.100.7", duration: "2m", type: "ban", reason: "test" }, signal),
    () => cscli.decisionsDelete(1, signal), () => cscli.alertsQuery({ limit: 100 }, signal), () => cscli.allowlistsList(signal),
    () => cscli.allowlistsCreate("test", "test", signal), () => cscli.allowlistsAdd("test", "198.51.100.7", "", undefined, signal),
    () => cscli.allowlistsRemove("test", "198.51.100.7", signal), () => cscli.hubList(signal), () => cscli.hubUpdate(signal),
    () => cscli.hubUpgrade(signal), () => cscli.appsecRulesList(signal), () => cscli.collectionsList(signal),
    () => cscli.bouncersList(signal), () => cscli.machinesList(signal), () => cscli.machinesAdd(signal),
    () => cscli.bouncersDelete(signal), () => cscli.bouncersAdd(signal), () => cscli.lapiStatus(signal),
    () => cscli.capiRegister(signal), () => cscli.capiStatus(signal)];
  for (const command of commands) expect(await command().catch((error: unknown) => error)).toBeInstanceOf(CscliAbortedError);
  expect(fake.children).toHaveLength(0);
});

test("caller cancellation affects only its command; abortAll drains every other child and rejects future work", async () => {
  const fake = hangingProcesses(undefined, true);
  const cscli = createCscli({ paths, processes: cancellableProcesses(fake.processes) });
  const controller = new AbortController();
  const cancelled = cscli.hubUpdate(controller.signal).catch((error: unknown) => error);
  const pending = cscli.bouncersList().catch((error: unknown) => error);
  controller.abort("private reason");
  expect(await cancelled).toBeInstanceOf(CscliAbortedError);
  expect(fake.children[0]?.signals).toEqual(["SIGTERM"]);
  expect(fake.children[1]?.signals).toEqual([]);
  await cscli.abortAll("private shutdown reason");
  expect(String(await pending)).toBe("Error: CrowdSec command cancelled during shutdown");
  expect(fake.children[1]?.signals).toEqual(["SIGTERM"]);
  expect(await cscli.hubUpgrade().catch(String)).toContain("cancelled during shutdown");
  await cscli.abortAll("idempotent"); expect(fake.children).toHaveLength(2);
});

test("normal completion removes abort listeners and never kills an exited command", async () => {
  const fake = hangingProcesses(); const controller = new AbortController();
  const cscli = createCscli({ paths, processes: cancellableProcesses(fake.processes) });
  const operation = cscli.hubUpdate(controller.signal); fake.children[0]!.finish(); await operation;
  controller.abort(); await cscli.abortAll("shutdown");
  expect(fake.children[0]?.signals).toEqual([]);
});

for (const operation of ["update", "upgrade"] as const) {
  test(`area.stop cancels in-flight hub ${operation}, restores upgrade snapshots and drains queued work inside ten seconds`, async () => {
    const f = createTestLayout(); const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files); migrateCore(db); migrateNginx(db);
    const root = f.config.crowdsecDir;
    f.files.mkdir(join(root, "hub")); f.files.writeText(join(root, "hub/item.yaml"), "operator content");
    f.files.mkdir(join(root, "data")); f.files.writeText(join(root, "data/crowdsec.db"), "live database");
    let started!: () => void; const running = new Promise<void>((resolve) => { started = resolve; });
    const fake = hangingProcesses((argv) => {
      if (argv[0] !== f.config.cscliBinary) return undefined;
      if (argv[5] === "hub" && argv[6] === operation) {
        f.files.writeText(join(root, "hub/item.yaml"), "interrupted upgrade"); started(); return undefined;
      }
      return { ...result, stdout: argv[6] === "list" ? "{}" : "" };
    });
    const area = createCrowdsecArea({ paths: f.config, files: f.files, db, processes: fake.processes,
      secrets: createSecretBox(Buffer.alloc(32, 7)), logger: createLogger("test", () => {}), nginx: { reopen: () => true } });
    const hub = createHub({ crowdsec: area, db, files: f.files, root, now: () => new Date(), invalidate() {} });
    try {
      area.supervisor.start();
      const request = hub.operate(operation === "upgrade");
      await running;
      const queued = operation === "upgrade" ? area.upgradeHub().catch((error: unknown) => error) : null;
      const since = performance.now(); await area.stop();
      const elapsed = performance.now() - since;
      expect(elapsed).toBeLessThan(9000);
      const response = await request;
      expect(response).toMatchObject({ outcome: "failed", changed: [] });
      expect(response.error).toContain("cancelled during shutdown");
      expect(f.files.readText(join(root, "data/crowdsec.db"))).toBe("live database");
      if (operation === "upgrade") {
        expect(f.files.readText(join(root, "hub/item.yaml"))).toBe("operator content");
        expect(await queued).toBeInstanceOf(CscliAbortedError);
      }
      const child = fake.children.find(({ argv }) => argv[5] === "hub" && argv[6] === operation);
      expect(child?.signals).toEqual(["SIGTERM", "SIGKILL"]);
      expect(fake.children[0]?.signals).toEqual(["SIGTERM", "SIGKILL"]);
      expect(area.status().running).toBe(false);
      expect(await area.cscli.hubUpdate().catch(String)).toContain("cancelled during shutdown");
      const refused = await hub.operate(true);
      expect(refused).toMatchObject({ outcome: "failed", changed: [] });
      expect(refused.error).toContain("cancelled during shutdown");
      console.log(`CANCELLATION PASS: hub ${operation}; TERM/KILL; failed envelope; area.stop ${Math.round(elapsed)}ms (< 10000ms)`);
    } finally { await area.stop(); db.close(); f.cleanup(); }
  }, 12000);
}
