import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { migrateCore } from "../main";
import { createConfigEngine } from "../nginx/engine";

const actor = { kind: "system" as const, role: "admin" as const, label: "crowdsec-test" };
test("engine supplies CrowdSec context to preview/apply, omits secrets from files, and calls AppSec without an nginx reload", async () => {
  const f = createTestLayout(); const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files); migrateCore(db);
  let worker = 10; let reloads = 0; let securityApplies = 0; let fail = false;
  const engine = createConfigEngine({ db, paths: f.config, files: f.files, logger: createLogger("test", () => {}), verificationMs: 1,
    observation: { prepare() {}, workers: () => [worker], errorLog: () => Buffer.alloc(0) },
    supervisor: { status: () => ({ running: true, pid: 1, restarts: 0, since: null, lastExitCode: null }), reload: () => { reloads++; worker++; return Promise.resolve(true); } },
    processes: { run: () => Promise.resolve({ exitCode: 0, stdout: "", stderr: "", durationMs: 1, stdoutTruncated: false, stderrTruncated: false }) } });
  engine.connectCrowdsec({ renderContext: () => ({ enabled: true, apiKey: "0123456789abcdefghijklmnopqrstuv" }), afterApply: () => {
    securityApplies++; return fail ? Promise.reject(new Error("AppSec rejected")) : Promise.resolve();
  } });
  try {
    await engine.ensureInitialGeneration();
    expect(securityApplies).toBe(0);
    const content = f.files.readText(join(f.config.dataDir, "nginx/gen-1/crowdsec/bouncer.conf"));
    expect(content).toContain("API_KEY="); expect(f.files.mode(join(f.config.dataDir, "nginx/gen-1/crowdsec/bouncer.conf"))).toBe(0o600);
    expect(engine.generationFiles(1)?.has("crowdsec/bouncer.conf")).toBe(false);
    expect((await engine.renderPreview()).has("crowdsec/bouncer.conf")).toBe(false);
    expect((await engine.renderPreview()).has("http/00-crowdsec.conf")).toBe(true);
    expect((await engine.apply("exclusion-only", actor)).status).toBe("unchanged");
    expect(securityApplies).toBe(1); expect(reloads).toBe(0);
    fail = true;
    expect((await engine.apply("exclusion-failed", actor)).status).toBe("failed");
    expect(reloads).toBe(0);
    db.execute("UPDATE settings SET value = ? WHERE key = 'nginx.default_site'", [JSON.stringify({ mode: "landing" })]);
    expect((await engine.apply("both-failed", actor)).status).toBe("rolled_back");
    expect(reloads).toBe(2); expect(engine.status().currentGeneration).toBe(1);
  } finally { engine.close(); db.close(); f.cleanup(); }
});
