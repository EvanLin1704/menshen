import { expect, test } from "bun:test";
import { createCscli, CscliAbortedError, CscliOutputLimitError } from "./cscli";
import type { AlertsQuery } from "./cscli";
import { countRawAlerts } from "./alerts-csv";
import alerts from "./fixtures/alerts.json";
import allowlists from "./fixtures/allowlists.json";
import bouncers from "./fixtures/bouncers.json";
import machines from "./fixtures/machines.json";
import hub from "./fixtures/hub.json";
import rules from "./fixtures/appsec-rules.json";
import collections from "./fixtures/collections.json";

test("cscli parses recorded real outputs (nested decisions, nullable events, omitted empty meta values)", async () => {
  const responses = new Map<string, unknown>([["alerts", alerts], ["allowlists", allowlists],
    ["bouncers", bouncers], ["machines", machines], ["hub", hub], ["appsec-rules", rules], ["collections", collections]]);
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv, options) {
      expect(argv.slice(0, 5)).toEqual(["/usr/local/bin/cscli", "-c", "/data/crowdsec/config.yaml", "-o", "json"]);
      expect(options.env).toEqual({ HOME: "/data/crowdsec" });
      return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: JSON.stringify(responses.get(argv[5] ?? "")), stderr: "", stdoutTruncated: false, stderrTruncated: false });
    },
  } });
  expect((await cscli.alertsQuery({ limit: 100 })).length).toBeGreaterThan(0);
  expect((await cscli.allowlistsList())[0]?.items).toHaveLength(6);
  expect((await cscli.bouncersList())[0]?.name).toBe("npc-nginx");
  expect((await cscli.machinesList())[0]?.machineId).toBe("npc");
  expect(Object.keys(await cscli.hubList()).length).toBeGreaterThan(0);
  expect(Object.keys(await cscli.appsecRulesList())).toContain("appsec-rules");
  expect(Object.keys(await cscli.collectionsList())).toContain("collections");
});

const raw = await Bun.file(new URL("./fixtures/alerts.raw.csv", import.meta.url)).text();
test("IPS raw alert count filters validated scenario prefixes without a limited JSON list or decision-type filter", async () => {
  const rows = ["crowdsecurity/suricata-major-severity", "crowdsecurity/suricata-high-medium-severity", "crowdsecurity/http-probing", "other/crowdsecurity/suricata-test"];
  const csv = "id,scope,value,reason,country,as,decisions,created_at,kind\n" + rows.map((name, i) =>
    `${i + 1},Ip,198.51.100.7,${name},,,ban:1,2026-11-10T09:37:28Z,crowdsec\n`).join("");
  const calls: string[][] = [];
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv) { calls.push([...argv]); return Promise.resolve({ exitCode: 0, durationMs: 1,
      stdout: csv, stderr: "", stdoutTruncated: false, stderrTruncated: false }); },
  } });
  expect(await cscli.alertsCount({ sinceSeconds: 86400, scenarioPrefix: "crowdsecurity/suricata-" })).toBe(2);
  expect(calls[0]?.slice(5)).toEqual(["alerts", "list", "--limit=0", "--since=86400s"]);
  for (const scenarioPrefix of ["", "--help", "a\n", "x".repeat(201)]) expect(await cscli.alertsCount({ sinceSeconds: 86400, scenarioPrefix }).catch((error: unknown) => error)).toBeInstanceOf(Error);
  expect(calls).toHaveLength(1);
});
test("bounded alert queries validate every filter before argv, including flag-looking scenario values", async () => {
  const calls: string[][] = [];
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv) {
      calls.push([...argv]);
      return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: argv[4] === "raw" ? raw : "[]", stderr: "", stdoutTruncated: false, stderrTruncated: false });
    },
  } });
  const signal = new AbortController().signal;
  await cscli.alertsQuery({ limit: 500, sinceSeconds: 86400, untilSeconds: 30, ip: "2001:db8::7", scenario: "--help" }, signal);
  expect(calls.at(-1)).toEqual(["/usr/local/bin/cscli", "-c", "/data/crowdsec/config.yaml", "-o", "json",
    "alerts", "list", "--limit=500", "--since=86400s", "--until=30s", "--ip=2001:db8::7", "--scenario=--help"]);
  for (const limit of [1, 2000]) {
    await cscli.alertsQuery({ limit });
    expect(calls.at(-1)?.slice(5)).toEqual(["alerts", "list", `--limit=${limit}`]);
  }
  for (const ip of ["198.51.100.7", "2001:db8::7"]) await cscli.alertsQuery({ limit: 1, ip, scenario: "情境 'quoted', spaced" });
  for (const value of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "1", null]) {
    for (const key of ["limit", "sinceSeconds", "untilSeconds"]) {
      expect(() => cscli.alertsQuery({ limit: 10, [key]: value })).toThrow();
    }
    expect(await cscli.alertsCount({ sinceSeconds: value as number }).catch((error: unknown) => error)).toBeInstanceOf(Error);
  }
  for (const input of [{ limit: 2001 }, { limit: 10, ip: "--help" }, { limit: 10, ip: "198.51.100.0/24" },
    { limit: 10, ip: "198.51.100.7\n" }, { limit: 10, scenario: "" }, { limit: 10, scenario: "x".repeat(201) },
    ...["\0", "\r", "\n", "\t", "\u007f", "\u0085"].map(char => ({ limit: 10, scenario: `x${char}y` }))]) {
    expect(() => cscli.alertsQuery(input as AlertsQuery)).toThrow();
  }
  expect(calls).toHaveLength(5);
  expect(await cscli.alertsCount({ sinceSeconds: 86400 }, signal)).toBe(1);
  expect(calls.at(-1)).toEqual(["/usr/local/bin/cscli", "-c", "/data/crowdsec/config.yaml", "-o", "raw",
    "alerts", "list", "--limit=0", "--since=86400s"]);
  expect(await cscli.alertsCount({ sinceSeconds: 1 }, AbortSignal.abort()).catch((error: unknown) => error)).toBeInstanceOf(CscliAbortedError);
  expect(calls).toHaveLength(6);
});

test("raw counter reads captured v1.8.2 CSV and counts quoted multiline records at retained volume", () => {
  const [header, row] = raw.trimEnd().split("\n");
  expect(countRawAlerts(raw)).toBe(1);
  expect(countRawAlerts(header + "\n")).toBe(0);
  const multiline = row!.replace("captured", "captured\nsecond line");
  const full = header + "\n" + Array.from({ length: 5000 }, (_, i) => multiline.replace(/^1,/, `${i + 1},`) + "\n").join("");
  expect(countRawAlerts(full)).toBe(5000);
  expect(countRawAlerts(raw.replaceAll("\n", "\r\n"))).toBe(1);
  expect(countRawAlerts(raw.trimEnd())).toBe(1);
  for (const invalid of ["", "id,reason\n1,test\n", raw + "2,short\n", raw.replace("1,Ip", "no,Ip"),
    raw.replace('"W1,', 'W1,"'), raw.replace("fixture\"", "fixture"), raw.replace("fixture\"", 'fixture"oops'),
    raw.replace("2026-11-10T09:37:28Z", "invalid")]) expect(() => countRawAlerts(invalid)).toThrow();
});

test("output cap errors survive JSON parsing and raw reads without leaking process output", async () => {
  let truncated = true;
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run() { return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: "PRIVATE", stderr: "PRIVATE", stdoutTruncated: truncated, stderrTruncated: false }); },
  } });
  expect(await cscli.alertsQuery({ limit: 500 }).catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
  expect(await cscli.alertsCount({ sinceSeconds: 86400 }).catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
  truncated = false;
  expect(await cscli.alertsQuery({ limit: 500 }).catch(String)).toContain("returned invalid data or failed");
  expect(await cscli.alertsCount({ sinceSeconds: 86400 }).catch(String)).toContain("returned invalid CSV");
});

test("cscli deletes all decisions for validated IPs/ranges through argv and honours cancellation", async () => {
  const calls: string[][] = [];
  const signal = new AbortController().signal;
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv, options) {
      calls.push([...argv]);
      expect(options.signal).toBeInstanceOf(AbortSignal);
      expect(options.signal?.aborted).toBe(false);
      return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false });
    },
  } });
  for (const value of ["203.0.113.9", "2001:db8::9", "203.0.113.0/24", "2001:db8::/64", "203.0.113.9/32"]) {
    await cscli.decisionsDeleteByValue(value, signal);
    expect(calls.at(-1)).toEqual(["/usr/local/bin/cscli", "-c", "/data/crowdsec/config.yaml", "-o", "json",
      "decisions", "delete", value.includes("/") ? "--range" : "--ip", value]);
  }
  for (const value of ["--all", "203.0.113.9; id", "203.0.113.9\n", "203.0.113.0/33"]) expect(() => cscli.decisionsDeleteByValue(value)).toThrow();
  expect(await cscli.decisionsDeleteByValue("203.0.113.9", AbortSignal.abort()).catch((error: unknown) => error)).toBeInstanceOf(CscliAbortedError);
  expect(calls).toHaveLength(5);
});
