import { join } from "node:path";
import { SessionInfoSchema, z } from "@npc/shared";
import type { HubOperationResult } from "@npc/shared";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { createSecretBox, loadOrCreateMasterKey } from "../adapters/secrets";
import { createApp, createAreas } from "../app";
import { migrateCore } from "../main";
import { readSecuritySettings } from "../settings";
import { createCscli, CliAlertsSchema, CliAllowlistsSchema } from "../crowdsec/cscli";
import type { ProcessAdapter, ProcessResult } from "../adapters/spawn";
import type { Fetch } from "./common";
import decisionsFixture from "../crowdsec/fixtures/decisions.json";
import alertsFixture from "../crowdsec/fixtures/alerts.json";
import allowlistsFixture from "../crowdsec/fixtures/allowlists.json";
import hubFixture from "../crowdsec/fixtures/hub.json";
import rulesFixture from "../crowdsec/fixtures/appsec-rules.json";
import caseNames from "./fixtures/hub-case-names.json";

export async function securityFixture(fetcher: Fetch = () => { throw new Error("Network forbidden in tests"); }) {
  const f = createTestLayout();
  const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files); migrateCore(db);
  const lines: string[] = [], commands: string[][] = [];
  let time = new Date("2026-10-30T12:00:00.000Z"), workers = 0, appsec = 0, reject = false, appsecReject = false, capiReject = false;
  const decisions = CliAlertsSchema.parse(structuredClone(decisionsFixture));
  const alerts = CliAlertsSchema.parse(structuredClone(alertsFixture));
  const rawAlerts = (await Bun.file(new URL("../crowdsec/fixtures/alerts.raw.csv", import.meta.url)).text()).trimEnd().split("\n");
  let alertCount = 2;
  let decisionOutput: { csv: string; truncated: boolean } | undefined;
  const csv = (header: string, rows: (string | number | boolean)[][]) => header + "\n" +
    rows.map((row) => row.map((value) => '"' + String(value).replaceAll('"', '""') + '"').join(",") + "\n").join("");
  const allowlists = CliAllowlistsSchema.parse(structuredClone(allowlistsFixture));
  let intercept: ((argv: readonly string[]) => Promise<ProcessResult> | undefined) | undefined;
  let hubOperation: () => Promise<HubOperationResult> = () => Promise.resolve({ outcome: "unchanged", changed: [] });
  const now = () => time;
  const output = (value: unknown, exitCode = 0) => ({ exitCode, stdout: JSON.stringify(value), stderr: "private-output-never-reflected",
    durationMs: 1, stdoutTruncated: false, stderrTruncated: false });
  const processes: ProcessAdapter = { start() { throw new Error("No daemons in unit tests"); }, run(argv) {
    if (argv[0] !== f.config.cscliBinary) return intercept?.(argv) ?? Promise.resolve(output({}, reject ? 1 : 0));
    const args = argv.slice(5); commands.push(args);
    const [area, operation] = args;
    const flag = (name: string) => args.find((value) => value.startsWith(`${name}=`))?.slice(name.length + 1) ?? (args.includes(name) ? args[args.indexOf(name) + 1] ?? "" : "");
    if (area === "decisions") {
      if (operation === "list" && decisionOutput) return Promise.resolve({ ...output(null), stdout: decisionOutput.csv, stdoutTruncated: decisionOutput.truncated });
      if (operation === "add") decisions.push({ id: 100 + decisions.length, scenario: flag("--reason") || "manual 'ban' from 'npc'", created_at: now().toISOString(),
        source: { ip: flag("--ip") || flag("--range") }, events_count: 1, decisions: [{ id: 100 + decisions.length,
          value: flag("--ip") || flag("--range"), type: flag("--type"), scenario: flag("--reason") || "manual 'ban' from 'npc'", origin: "cscli", duration: flag("--duration"),
          scope: args.includes("--range") ? "Range" : "Ip" }] });
      if (operation === "delete") for (const row of decisions) row.decisions = row.decisions?.filter((item) =>
        args.includes("--id") ? item.id !== Number(flag("--id")) : item.value !== (flag("--ip") || flag("--range"))) ?? [];
      const latest = new Map(decisions.flatMap((row) => (row.decisions ?? []).map((item) => [item.value, item.id] as const)));
      if (operation === "list") {
        if (argv[4] !== "raw") throw new Error("Decisions must use raw CSV");
        return Promise.resolve({ ...output(null), stdout: csv("id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id",
          decisions.flatMap((row) => (row.decisions ?? []).filter((item) => latest.get(item.value) === item.id &&
            (!flag("--value") || item.value === flag("--value")) && (!flag("--type") || item.type === flag("--type")) &&
            (!flag("--origin") || item.origin === flag("--origin"))).map((item) => [item.id, item.origin, `${item.scope}:${item.value}`,
            item.scenario, item.type, "", "", row.events_count, item.duration.endsWith("d") ? `${Number.parseInt(item.duration) * 24}h` : item.duration,
            item.simulated ?? false, row.id]))) });
      }
      return Promise.resolve(output({}));
    }
    if (area === "alerts") {
      if (argv[4] === "raw") return Promise.resolve({ ...output(null), stdout: flag("--type") ?
        csv("id,scope,value,reason,country,as,decisions,created_at,kind", decisions.filter((row) => row.decisions?.some((item) => item.type === flag("--type")))
          .map((row) => [row.id, row.source.scope ?? "Ip", row.source.ip ?? "", row.scenario, "", "", `${flag("--type")}:1`, row.created_at ?? row.start_at!, "cscli"])) :
        rawAlerts[0] + "\n" + Array.from({ length: alertCount }, (_, i) => rawAlerts[1]!.replace(/^1,/, `${i + 1},`) + "\n").join("") });
      return Promise.resolve(output(alerts.filter((row) => (!flag("--ip") || row.source.ip === flag("--ip")) &&
        (!flag("--scenario") || row.scenario === flag("--scenario")) &&
        (!flag("--since") || Date.parse(row.created_at ?? row.start_at!) >= now().getTime() - Number.parseInt(flag("--since")) * 1000) &&
        (!flag("--until") || Date.parse(row.created_at ?? row.start_at!) <= now().getTime() - Number.parseInt(flag("--until")) * 1000))
        .sort((a, b) => b.id - a.id).slice(0, Number(flag("--limit")))));
    }
    if (area === "allowlists") {
      const list = allowlists.find((row) => row.name === args[2]);
      if (operation === "add" && list) {
        list.items ??= []; list.items.push({ value: args[3] ?? "", description: flag("--comment"), created_at: now().toISOString(),
          expiration: args.includes("--expiration") ? new Date(now().getTime() + Number.parseInt(flag("--expiration")) * 1000).toISOString() : "0001-01-01T00:00:00.000Z" });
      }
      if (operation === "remove" && list) list.items = list.items?.filter((item) => item.value !== args[3]) ?? [];
      return Promise.resolve(output(operation === "list" ? allowlists : {}));
    }
    if (area === "hub") return Promise.resolve(output(operation === "list" ? { ...hubFixture,
      "appsec-rules": [...hubFixture["appsec-rules"], ...caseNames["appsec-rules"]], scenarios: [...hubFixture.scenarios, ...caseNames.scenarios] } : {}));
    if (area === "appsec-rules") return Promise.resolve(output({ "appsec-rules": [...rulesFixture["appsec-rules"], ...caseNames["appsec-rules"]] }));
    if (area === "capi") {
      if (operation === "register" && !capiReject) {
        f.files.mkdir(f.config.crowdsecDir); f.files.writeText(join(f.config.crowdsecDir, "online_api_credentials.yaml"), "private-capi-credentials");
      }
      return Promise.resolve(output({}, capiReject ? 1 : 0));
    }
    throw new Error("Unexpected fake command");
  } };
  const logger = createLogger("security-test", (line) => lines.push(line));
  const secrets = createSecretBox(loadOrCreateMasterKey(f.config.dataDir, f.files));
  const status = () => ({ running: true, pid: 100, restarts: 0, since: null, lastExitCode: null });
  const areas = createAreas({ db, files: f.files, spawn: processes, secrets, config: f.config, now, logger, fetch: fetcher },
    { status, reload() { workers++; return Promise.resolve(true); } },
    { observation: { prepare() {}, errorLog: () => Buffer.alloc(0), workers: () => [workers + 200] }, verificationMs: 1 });
  const cli = createCscli({ processes, paths: f.config });
  const applyAppsec = () => { appsec++; if (appsecReject) return Promise.reject(new Error("Private appsec diagnostics")); return Promise.resolve(); };
  areas.security.connectCrowdsec({ cscli: cli, applyAppsec, registerCapi: () => cli.capiRegister(), upgradeHub: () => hubOperation(),
    renderContext: () => ({ enabled: true, apiKey: "test-bouncer-key-0123456789" }),
    status: () => ({ running: true, pid: 100, restarts: 0, lapi: true, bouncerRegistered: true, machineRegistered: true, lastHubUpdate: readSecuritySettings(db).hub.lastUpdateAt }) });
  areas.engine.connectCrowdsec({ afterApply: applyAppsec, renderContext: () => {
    const row = db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.captcha_secret_enc'")[0];
    const sealed = z.string().nullable().parse(JSON.parse(row?.value ?? "null") as unknown);
    return { enabled: true, apiKey: "test-bouncer-key-0123456789", settings: readSecuritySettings(db),
      captchaSecret: sealed === null ? null : secrets.open(sealed, "security.captcha_secret_enc") };
  } });
  await areas.engine.ensureInitialGeneration(); areas.auth.startup();
  const app = createApp({ areas, files: f.files, logger });
  const raw = (path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) => app.request(`/api/v1${path}`, {
    method, headers: { ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const identity = async (email: string, setup = false) => {
    const password = "test-password-123456";
    const response = await raw(setup ? "/setup" : "/auth/login", "POST", setup ? { email, password, name: "Test" } : { email, password });
    const value: unknown = await response.json();
    const session = SessionInfoSchema.parse(setup ? value : z.object({ session: SessionInfoSchema }).parse(value).session);
    const cookie = response.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    return { session, request: (path: string, method = "GET", body?: unknown) => raw(path, method, body, { Cookie: cookie, "X-CSRF-Token": session.csrfToken }) };
  };
  return { ...f, db, areas, app, raw, commands, cli, lines, now, alerts,
    setAlertCount(count: number) { alertCount = count; },
    setDecisionsCsv(csv: string, truncated = false) { decisionOutput = { csv, truncated }; },
    identity, admin: () => identity("admin@example.test", true), appsecCalls: () => appsec,
    advance(ms: number) { time = new Date(time.getTime() + ms); }, reject(value: boolean) { reject = value; },
    rejectAppsec(value: boolean) { appsecReject = value; }, rejectCapi(value: boolean) { capiReject = value; },
    hubOperation(operation: () => Promise<HubOperationResult>) { hubOperation = operation; },
    intercept(handler: typeof intercept) { intercept = handler; },
    cleanup() { areas.security.close(); areas.engine.close(); db.close(); f.cleanup(); },
  };
}

export function mmdbFixture(type = "DBIP-Country-Lite"): Buffer {
  const string = (text: string) => Buffer.concat([Buffer.from([0x40 | Buffer.byteLength(text)]), Buffer.from(text)]);
  const integer = (value: number) => Buffer.from([0xc4, value >>> 24, value >>> 16, value >>> 8, value]);
  const entries = Object.entries({ database_type: type, node_count: 1, record_size: 24, ip_version: 4,
    binary_format_major_version: 2, binary_format_minor_version: 0, build_epoch: 1793361600 });
  return Buffer.concat([Buffer.from([0, 0, 1, 0, 0, 1]), Buffer.alloc(16), Buffer.from("abcdef4d61784d696e642e636f6d", "hex"),
    Buffer.from([0xe0 | entries.length]), ...entries.flatMap(([key, value]) => [string(key), typeof value === "string" ? string(value) : integer(value)])]);
}
