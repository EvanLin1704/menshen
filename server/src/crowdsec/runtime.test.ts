import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { createFileSystem } from "../adapters/fs";
import { createSecretBox } from "../adapters/secrets";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import type { ChildProcess, ProcessAdapter, ProcessResult, SpawnOptions } from "../adapters/spawn";
import { migrateCore } from "../main";
import { migrateNginx } from "../nginx/migration";
import { NginxSupervisor } from "../supervisor/nginx";
import { emptyModel, proxyModel } from "../nginx/fixtures";
import { renderGeneration } from "../nginx/render";
import { CrowdsecSupervisor } from "./supervisor";
import { createCscli } from "./cscli";
import { bootstrap, bouncerSetting, privateRanges, reconcilePrivateAllowlist } from "./bootstrap";
import { renderConfig, renderProfiles, wafScenarios } from "./config";
import { applyAppsec, renderAppsecConfig, renderCrsSetup } from "./appsec";
import { createLogRotation } from "./logs";
import { copyTree, removeTree } from "./files";
import { createCrowdsecArea } from "./area";
import { bouncerConfig } from "../nginx/render/crowdsec";

const result: ProcessResult = { exitCode: 0, stdout: "", stderr: "", durationMs: 1, stdoutTruncated: false, stderrTruncated: false };
const logger = createLogger("test", () => {});
const key = "0123456789abcdefghijklmnopqrstuv";
function fakeChild() {
  let finish!: (value: ProcessResult) => void;
  const signals: NodeJS.Signals[] = [];
  const child: ChildProcess = { pid: 123, exited: new Promise((resolve) => { finish = resolve; }),
    kill(signal = "SIGTERM") { signals.push(signal); if (signal === "SIGKILL" || signal === "SIGQUIT") finish(result); } };
  return { child, signals, finish: (code = 0) => finish({ ...result, exitCode: code }) };
}

test("CrowdSec inherits stdio, HUP reloads, TERM escalates within budget, stop is idempotent", async () => {
  const child = fakeChild();
  const calls: { argv: readonly string[]; options: SpawnOptions }[] = [];
  const supervisor = new CrowdsecSupervisor({ paths: { crowdsecBinary: "/bin/crowdsec", crowdsecDir: "/data/crowdsec" }, logger, killAfterMs: 15,
    processes: { start(argv, options) { calls.push({ argv, options }); return child.child; }, run: () => Promise.resolve(result) } });
  expect(await supervisor.reload()).toBe(false);
  supervisor.start(); supervisor.start();
  expect(calls).toEqual([{ argv: ["/bin/crowdsec", "-c", "/data/crowdsec/config.yaml"], options: { env: { TZ: "UTC" }, stdio: "inherit" } }]);
  expect(supervisor.status()).toMatchObject({ running: true, pid: 123, restarts: 0 });
  expect(await supervisor.reload()).toBe(true);
  const start = performance.now();
  const stop = supervisor.stop(); expect(supervisor.stop()).toBe(stop); await stop;
  expect(performance.now() - start).toBeLessThan(200);
  expect(child.signals).toEqual(["SIGHUP", "SIGTERM", "SIGKILL"]);
  expect(supervisor.status().running).toBe(false);
  expect(await supervisor.reload()).toBe(false);
});

test("CrowdSec backoff doubles, caps, counts restarts, and cancels pending restart on stop", async () => {
  const children: ReturnType<typeof fakeChild>[] = [];
  const backoffs: number[] = [];
  const supervisor = new CrowdsecSupervisor({ paths: { crowdsecBinary: "/unused", crowdsecDir: "/data/crowdsec" }, backoffMs: 2, backoffCapMs: 4,
    logger: createLogger("test", (line) => { const value = JSON.parse(line) as { backoffMs?: number }; if (value.backoffMs) backoffs.push(value.backoffMs); }),
    processes: { start() { const item = fakeChild(); children.push(item); return item.child; }, run: () => Promise.resolve(result) } });
  supervisor.start();
  for (let i = 0; i < 3; i++) {
    children.at(-1)!.finish(1);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  expect(backoffs).toEqual([2, 4, 4]); expect(supervisor.status().restarts).toBe(3);
  children.at(-1)!.finish(1); await Promise.resolve(); await supervisor.stop();
  await new Promise((resolve) => setTimeout(resolve, 10)); expect(children).toHaveLength(4);
});

test("nginx reopen signals only USR1 on the running master", async () => {
  const child = fakeChild();
  const supervisor = new NginxSupervisor({ paths: { nginxBinary: "/unused", nginxConfig: "/unused" }, logger,
    processes: { start: () => child.child, run: () => { throw new Error("Reopen must not run config test"); } } });
  expect(supervisor.reopen()).toBe(false); supervisor.start(); expect(supervisor.reopen()).toBe(true);
  expect(child.signals).toEqual(["SIGUSR1"]); await supervisor.stop(); expect(supervisor.reopen()).toBe(false);
});

test("typed config and profiles are stable, offline by default and CAPI opt-in only", () => {
  const settings = emptyModel().settings.security;
  expect(renderConfig("/data/crowdsec", settings)).toMatchSnapshot();
  expect(renderProfiles(["captcha.example"])).toMatchSnapshot();
  expect(renderConfig("/data/crowdsec", { ...settings, communityBlocklist: true })).toContain('"online_client"');
  expect(renderConfig("/data/crowdsec", settings)).not.toContain('"online_client"');
  expect(renderCrsSetup("seed\n", { ...settings, paranoiaLevel: 4 })).toContain("tx.blocking_paranoia_level=4");
  expect([...wafScenarios]).toMatchSnapshot();
});
test("alerts for single WAF hits and for detect mode never become a decision, on captcha hosts either", () => {
  const filters = renderProfiles(["captcha.example"]).split("---\n").map((part) => (JSON.parse(part) as { filters: string[] }).filters);
  expect(filters).toHaveLength(2);
  for (const [filter] of filters) expect(filter).toStartWith('Alert.Remediation == true && !(Alert.GetScenario() in ["crowdsecurity/appsec-native","crowdsecurity/crowdsec-appsec-outofband"]) && ');
  expect(filters[0]![0]).toContain('GetMeta("target_host")');
  for (const [, content] of wafScenarios) expect((JSON.parse(content) as { filter: string }).filter).toStartWith("evt.Meta.log_type == 'appsec-block'");
});

test("AppSec golden covers modes, body inspection, captcha and all exclusion variants", () => {
  const model = proxyModel();
  const host = model.proxyHosts[0]!;
  model.proxyHosts = [
    { ...host, domainNames: ["block.example"], wafMode: "block" },
    { ...host, id: 2, domainNames: ["detect.example", "*.detect.example"], wafMode: "detect", wafBodyInspection: false },
    { ...host, id: 3, domainNames: ["off.example"], wafMode: "off" },
    { ...host, id: 4, domainNames: ["captcha.example"], wafMode: "block", wafRemediation: "captcha" },
    { ...host, id: 5, domainNames: ["disabled.example"], enabled: false, wafMode: "block" },
  ];
  const exclusions = [
    { id: 1, createdAt: "2026-10-30T00:00:00Z", proxyHostId: 1, kind: "rule_id" as const, value: "942100", note: "" },
    { id: 2, createdAt: "2026-10-30T00:00:00Z", proxyHostId: 1, kind: "rule_name" as const, value: "crowdsecurity/vpatch-env-access", note: "" },
    { id: 3, createdAt: "2026-10-30T00:00:00Z", proxyHostId: 1, kind: "path" as const, value: "/wp-json/", note: "" },
  ];
  expect(renderAppsecConfig({ ...model, exclusions }, model.settings.security)).toMatchSnapshot();
  for (const attack of ['a.example" || true', "a.example\n", "${host}", "evil.example; return 200;"]) {
    model.proxyHosts[0]!.domainNames = [attack];
    expect(() => renderAppsecConfig({ ...model, exclusions: [] }, model.settings.security)).toThrow();
  }
  model.proxyHosts[0]!.domainNames = ["block.example"];
  for (const attack of ['/" || true', "/bad\n", "/a;}"]) {
    expect(() => renderAppsecConfig({ ...model, exclusions: [{ ...exclusions[2]!, value: attack }] }, model.settings.security)).toThrow();
  }
  expect(() => renderAppsecConfig({ ...model, exclusions: [{ ...exclusions[1]!, value: 'crowdsecurity/x")' }] }, model.settings.security)).toThrow();
});

test("nginx bouncer is private, configured, guarded, and exempt for default/ACME", () => {
  const model = proxyModel(); model.proxyHosts[0]!.wafMode = "off";
  const context = { enabled: true, apiKey: key, settings: { ...model.settings.security, appsecFailureAction: "deny" as const, captcha: { provider: "turnstile" as const, siteKey: "site" } }, captchaSecret: "secret" };
  const rendered = renderGeneration({ ...model, crowdsec: context });
  expect(rendered.get("http/00-crowdsec.conf")).toContain("pcall(library.init");
  expect(rendered.get("http/00-crowdsec.conf")).toMatch(/library\.init, "[^"]+", "menshen\/\d+\.\d+\.\d+"\)/);
  expect(rendered.get("http/proxy-1.conf")).toContain("set $crowdsec_disable_appsec 1;");
  expect(rendered.get("http/00-default.conf")).toContain("set $crowdsec_disable_bouncer 1;");
  expect(rendered.get("crowdsec/bouncer.conf")).toContain("APPSEC_FAILURE_ACTION=deny\n");
  expect(rendered.get("crowdsec/bouncer.conf")).toContain("SITE_KEY=site\nSECRET_KEY=secret\n");
  expect(() => bouncerConfig({ ...context, apiKey: "SECRET\nMODE=live" })).toThrow("Invalid private CrowdSec render context");
});

test("AppSec apply preserves previous bytes on rejected validation and failed reload health", async () => {
  const f = createTestLayout(); const path = join(f.config.dataDir, "appsec.yaml");
  try {
    const setup = join(f.config.dataDir, "crs-setup.conf");
    f.files.writeText(path, "old"); f.files.writeText(setup, "old setup"); let reloads = 0; let checks = 0;
    const deps = { files: f.files, path, content: "new", additional: new Map([[setup, "new setup"]]), reload: () => { reloads++; return Promise.resolve(true); },
      healthy: () => Promise.resolve(++checks > 1) };
    expect(await applyAppsec({ ...deps, validate: () => Promise.resolve(false) }).catch(String)).toContain("rejected");
    expect(reloads).toBe(0); expect(f.files.readText(path)).toBe("old");
    expect(f.files.readText(setup)).toBe("old setup");
    expect(await applyAppsec(deps).catch(String)).toContain("within 10 seconds");
    expect(reloads).toBe(2); expect(f.files.readText(path)).toBe("old");
    expect(f.files.readText(setup)).toBe("old setup");
    expect(await applyAppsec({ ...deps, healthy: () => Promise.resolve(true) })).toBe("applied");
    expect(f.files.mode(path)).toBe(0o600);
    expect(f.files.readText(setup)).toBe("new setup");
    expect(await applyAppsec(deps)).toBe("unchanged");
  } finally { f.cleanup(); }
});

test("rotation keeps one old file and signals reopen, retrying if nginx was down", () => {
  const f = createTestLayout(); let signals = 0; let running = false;
  try {
    f.files.mkdir(join(f.config.dataDir, "logs"));
    const path = join(f.config.dataDir, "logs/nginx-access.log"); f.files.writeText(path, "1234");
    const rotation = createLogRotation({ ...f, dataDir: f.config.dataDir, logger, limitBytes: 4, nginx: { reopen: () => { signals++; return running; } } });
    rotation.check(); expect(f.files.readText(path + ".1")).toBe("1234"); expect(f.files.readText(path)).toBe("");
    running = true; rotation.check(); expect(signals).toBe(2);
    f.files.writeText(path, "5678"); rotation.check(); expect(f.files.readText(path + ".1")).toBe("5678");
    expect(f.files.list(join(f.config.dataDir, "logs"))).toHaveLength(2); rotation.stop();
  } finally { f.cleanup(); }
});

test("hub validation regenerates WAF policy and rollback restores every rewritten file", async () => {
  const f = createTestLayout(), db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
  migrateCore(db); migrateNginx(db);
  const root = f.config.crowdsecDir, seed = join(f.config.runDir, "seed");
  const before = new Map([["appsec-configs/npc-main.yaml", "old AppSec"], ["data/crs-setup.conf", "old setup"],
    ["config.yaml", "active configuration"], ["profiles.yaml", "active profiles"]]);
  for (const [name, content] of before) { f.files.mkdir(join(root, name, "..")); f.files.writeText(join(root, name), content); }
  f.files.mkdir(join(seed, "data")); f.files.writeText(join(seed, "data/crs-setup.conf"), "# seed\n");
  db.execute(`INSERT INTO proxy_hosts(domain_names,forward_scheme,forward_host,forward_port,owner_user_id,created_at,updated_at,
    waf_mode,waf_disabled_categories,waf_anomaly_threshold)
    VALUES ('["tuned.test"]','http','localhost',80,1,'2026-11-20T00:00:00Z','2026-11-20T00:00:00Z','block','["sqli"]',10)`);
  let validated = false;
  const processes: ProcessAdapter = { run: () => Promise.resolve(result), start(argv) {
    if (argv[5] === "hub" && argv[6] === "upgrade") f.files.writeText(join(root, "data/REQUEST-942-SQLI.conf"),
      `SecAction "id:942100,tag:'paranoia-level/1'"\n`);
    if (argv[0] === f.config.crowdsecBinary) {
      validated = true;
      expect(f.files.readText(join(root, "appsec-configs/npc-main.yaml"))).toContain('RemoveInBandRuleByID(942100)');
      expect(f.files.readText(join(root, "data/crs-setup.conf"))).toContain("setvar:tx.inbound_anomaly_score_threshold=10");
      expect(f.files.readText(join(root, "config.yaml"))).toBe(before.get("config.yaml")!);
      expect(f.files.readText(join(root, "profiles.yaml"))).toBe(before.get("profiles.yaml")!);
    }
    return { pid: 123, kill() {}, exited: Promise.resolve({ ...result,
      exitCode: argv[0] === f.config.crowdsecBinary ? 1 : 0, stdout: argv[6] === "list" ? "{}" : "" }) };
  } };
  const area = createCrowdsecArea({ ...f, paths: { ...f.config, crowdsecSeed: seed }, db, processes,
    secrets: createSecretBox(Buffer.alloc(32, 7)), logger, nginx: { reopen: () => true } });
  try {
    expect((await area.upgradeHub()).outcome).toBe("failed");
    expect(validated).toBe(true);
    for (const [name, content] of before) expect(f.files.readText(join(root, name))).toBe(content);
    expect(f.files.exists(join(root, "data/REQUEST-942-SQLI.conf"))).toBe(false);
  } finally { await area.stop(); db.close(); f.cleanup(); }
});

for (const outcome of ["moved", "unusable"] as const) test(`hub upgrade to a ${outcome} CRS layout ${outcome === "moved" ? "carries the WAF tuning along" : "is rolled back"}`, async () => {
  const f = createTestLayout(), db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
  migrateCore(db); migrateNginx(db);
  const root = f.config.crowdsecDir, seed = join(f.config.runDir, "seed"), crs = join(root, "hub/appsec-rules/crowdsecurity/crs.yaml");
  for (const path of [join(seed, "data"), join(root, "data"), join(root, "appsec-configs"), join(root, "appsec-rules"), join(crs, "..")]) f.files.mkdir(path);
  f.files.writeText(join(seed, "data/crs-setup.conf"), "# seed\n"); f.files.writeText(join(root, "data/crs-setup.conf"), "# old\n");
  f.files.writeText(crs, "seclang_files_rules:\n - crs-setup.conf\n"); f.files.symlink(crs, join(root, "appsec-rules/crs.yaml"));
  db.execute(`INSERT INTO proxy_hosts(domain_names,forward_scheme,forward_host,forward_port,owner_user_id,created_at,updated_at,waf_mode,waf_anomaly_threshold)
    VALUES ('["tuned.test"]','http','localhost',80,1,'2026-12-25T00:00:00Z','2026-12-25T00:00:00Z','block',25)`);
  const setup = join(root, "data/crs/5.0.0/crs-setup.conf");
  let seen: string | undefined;
  const processes: ProcessAdapter = { run: () => Promise.resolve(result), start(argv) {
    if (argv[5] === "hub" && argv[6] === "upgrade") {
      f.files.mkdir(join(setup, "..")); f.files.writeText(setup, "# upstream 5\n");
      f.files.writeText(crs, `seclang_files_rules:\n - ${outcome === "moved" ? "crs/5.0.0/crs-setup.conf" : "crs/*/crs-setup.conf"}\n`);
    }
    if (argv[0] === f.config.crowdsecBinary) seen = f.files.readText(setup);
    return { pid: 123, kill() {}, exited: Promise.resolve({ ...result, exitCode: argv[0] === f.config.crowdsecBinary ? 1 : 0, stdout: argv[6] === "list" ? "{}" : "" }) };
  } };
  const area = createCrowdsecArea({ ...f, paths: { ...f.config, crowdsecSeed: seed }, db, processes,
    secrets: createSecretBox(Buffer.alloc(32, 7)), logger, nginx: { reopen: () => true } });
  try {
    await area.upgradeHub();
    if (outcome === "moved") {
      expect(seen).toStartWith("# upstream 5\n"); expect(seen).toContain("tx.inbound_anomaly_score_threshold=25"); expect(seen).toContain("tx.allowed_methods=");
    } else expect(seen).toBeUndefined();
    expect(f.files.readText(crs)).toBe("seclang_files_rules:\n - crs-setup.conf\n");
    expect(f.files.exists(setup)).toBe(false);
  } finally { await area.stop(); db.close(); f.cleanup(); }
});

test("seed copy permits read-only symlink leaves, preserves target, snapshot restores without following links", () => {
  const f = createTestLayout();
  try {
    const seed = join(f.config.dataDir, "seed"); const root = join(f.config.dataDir, "crowdsec");
    f.files.mkdir(seed); f.files.mkdir(join(root, "hub")); f.files.writeText(join(root, "hub/a.yaml"), "rule");
    f.files.symlink(join(root, "hub/a.yaml"), join(seed, "a.yaml"));
    const files = createFileSystem({ writable: [root], readOnlyFiles: [], readOnlyDirectories: [seed] });
    copyTree(files, seed, join(root, "rules"));
    expect(files.readlink(join(root, "rules/a.yaml"))).toBe(join(root, "hub/a.yaml"));
    expect(() => files.removeSymlink(join(seed, "a.yaml"))).toThrow();
    removeTree(files, join(root, "rules")); expect(files.readText(join(root, "hub/a.yaml"))).toBe("rule");
  } finally { f.cleanup(); }
});

test("bootstrap reconciles once, seals key, repairs missing bouncer, and adds only missing private entries", async () => {
  const f = createTestLayout(); const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
  migrateCore(db); migrateNginx(db);
  const seed = join(f.config.runDir, "seed"); f.files.mkdir(join(seed, "hub")); f.files.writeText(join(seed, "hub/.index.json"), "seed");
  const paths = { ...f.config, crowdsecSeed: seed };
  let machine = false; let bouncer = false; let allowlist = false; const ranges: string[] = [];
  const calls: string[][] = [];
  const processes: ProcessAdapter = { start() { throw new Error("Bootstrap is offline"); }, run(argv, options) {
    expect(options.env).toEqual({ HOME: paths.crowdsecDir });
    const args = argv.slice(5); calls.push([...args]); let stdout = "";
    if (args[0] === "machines" && args[1] === "list") stdout = JSON.stringify(machine ? [{ machineId: "npc", isValidated: true }] : []);
    if (args[0] === "machines" && args[1] === "add") { machine = true; f.files.writeText(join(paths.crowdsecDir, "local_api_credentials.yaml"), "credentials"); }
    if (args[0] === "bouncers" && args[1] === "list") stdout = JSON.stringify(bouncer ? [{ name: "npc-nginx", revoked: false, created_at: "2026-10-30T00:00:00Z" }] : []);
    if (args[0] === "bouncers" && args[1] === "add") { bouncer = true; stdout = key; }
    if (args[0] === "allowlists" && args[1] === "list") stdout = JSON.stringify(allowlist ? [{ name: "npc-private", created_at: "2026-10-30T00:00:00Z", items: ranges.map((value) => ({ value, created_at: "2026-10-30T00:00:00Z" })) }] : []);
    if (args[0] === "allowlists" && args[1] === "create") allowlist = true;
    if (args[0] === "allowlists" && args[1] === "add") ranges.push(args[3]!);
    return Promise.resolve({ ...result, stdout });
  } };
  const cscli = createCscli({ paths, processes }); const secrets = createSecretBox(Buffer.alloc(32, 7));
  const deps = { ...f, db, secrets, paths, cscli, settings: emptyModel().settings.security, captcha: [], logger };
  try {
    expect(await bootstrap(deps)).toBe(key); const stored = db.query<{ value: string }>("SELECT value FROM settings WHERE key = ?", [bouncerSetting])[0]!.value;
    expect(stored).not.toContain(key); expect(secrets.open(JSON.parse(stored) as string, bouncerSetting)).toBe(key);
    expect(await bootstrap(deps)).toBe(key);
    expect(calls.filter((args) => args[0] === "machines" && args[1] === "add")).toHaveLength(1);
    expect(calls.filter((args) => args[0] === "bouncers" && args[1] === "add")).toHaveLength(1);
    await reconcilePrivateAllowlist(cscli); await reconcilePrivateAllowlist(cscli); expect(ranges).toEqual(privateRanges);
    bouncer = false; await bootstrap(deps); expect(calls.filter((args) => args[0] === "bouncers" && args[1] === "add")).toHaveLength(2);
    expect(calls.some((args) => args[0] === "capi" || args[0] === "hub")).toBe(false);
    for (const [name, content] of wafScenarios) expect(f.files.readText(join(paths.crowdsecDir, "scenarios", name))).toBe(content);
    expect(f.files.mode(paths.crowdsecDir)).toBe(0o700);
    const area = createCrowdsecArea({ ...f, paths, db, secrets, processes, logger, nginx: { reopen: () => true } });
    expect(area.status()).toMatchObject({ running: false, pid: null, restarts: 0, lapi: false, bouncerRegistered: false, machineRegistered: false });
    await area.stop();
  } finally { db.close(); f.cleanup(); }
});

test("cscli refuses truncated output and never reflects credentials in failure diagnostics", async () => {
  const cscli = createCscli({ paths: { cscliBinary: "/cscli", crowdsecDir: "/data/crowdsec" },
    processes: { run: () => Promise.resolve({ ...result, stdout: key, stderr: key, stdoutTruncated: true }) } });
  expect(await cscli.bouncersAdd().catch(String)).toContain("cscli bouncer registration failed");
  expect(await cscli.bouncersList().catch(String)).toContain("invalid data or failed");
  expect(await cscli.lapiStatus()).toBe(false);
});

for (const wafMode of ["off", "detect", "block"] as const) for (const wafRemediation of ["ban", "captcha"] as const)
  for (const wafBodyInspection of [true, false]) for (const kind of ["none", "rule_id", "rule_name", "path"] as const) {
    test(`AppSec golden ${wafMode}/${wafRemediation}/body-${wafBodyInspection}/${kind}`, () => {
      const model = proxyModel(); Object.assign(model.proxyHosts[0]!, { wafMode, wafRemediation, wafBodyInspection });
      const exclusions = kind === "none" ? [] : [{ id: 1, proxyHostId: 1, createdAt: "2026-10-30T00:00:00Z", note: "", kind,
        value: kind === "rule_id" ? "942100" : kind === "rule_name" ? "crowdsecurity/vpatch-env-access" : "/safe/" }];
      expect(renderAppsecConfig({ ...model, exclusions }, model.settings.security)).toMatchSnapshot();
    });
  }
