import { expect, test } from "bun:test";
import { countRawAlerts, parseRawAlerts } from "./alerts-csv";
import { parseRawDecisions } from "./decisions-csv";
import { createCscli, CscliOutputLimitError } from "./cscli";
import type { AlertsRawFilters, DecisionsRawFilters } from "./cscli";

const raw = await Bun.file(new URL("./fixtures/decisions.raw.csv", import.meta.url)).text();
const bans = await Bun.file(new URL("./fixtures/alerts-ban.raw.csv", import.meta.url)).text();
const captchas = await Bun.file(new URL("./fixtures/alerts-captcha.raw.csv", import.meta.url)).text();

test("raw parsers read all three v1.8.2 fixtures, preserving IPv6, ranges and CSV quoting", () => {
  const rows = parseRawDecisions(raw);
  expect(rows).toHaveLength(7);
  expect(rows[0]).toEqual({ id: 2403, origin: "cscli", scope: "Ip", value: "2001:db8::7", reason: "ipv6 ban", type: "ban",
    eventsCount: 1, expiration: "59m57s", simulated: false, alertId: 19606 });
  expect(rows[1]).toMatchObject({ scope: "Range", value: "198.51.100.0/24", reason: 'quoted "x" range' });
  expect(rows[2]).toMatchObject({ type: "captcha", reason: "manual, with comma" });
  expect(parseRawAlerts(bans)).toHaveLength(5);
  expect(parseRawAlerts(bans)[1]).toEqual({ id: 19605, scope: "Range", value: "198.51.100.0/24", reason: 'quoted "x" range',
    createdAt: "2026-11-11T06:14:00Z", kind: "cscli" });
  expect(parseRawAlerts(captchas)[0]).toMatchObject({ id: 19604, reason: "manual, with comma", createdAt: "2026-11-11T06:14:00Z" });
  expect(countRawAlerts(bans)).toBe(5); expect(countRawAlerts(captchas)).toBe(1);
});

test("shared CSV reader handles multiline quotes, doubled quotes, CRLF, empty lists and final records without newline", () => {
  for (const newline of ["\n", "\r\n"]) {
    const decisions = raw.replace('"quoted ""x"" range"', '"quoted ""x""\nrange, again"').replaceAll("\n", newline);
    const alerts = bans.replace('"quoted ""x"" range"', '"quoted ""x""\nrange, again"').replaceAll("\n", newline);
    expect(parseRawDecisions(decisions)[1]?.reason).toBe(`quoted "x"${newline}range, again`);
    expect(parseRawAlerts(alerts)[1]?.reason).toBe(`quoted "x"${newline}range, again`);
    expect(countRawAlerts(alerts)).toBe(5);
  }
  for (const [csv, parse] of [[raw, parseRawDecisions], [bans, parseRawAlerts], [captchas, parseRawAlerts]] as const) {
    expect(parse(csv.trimEnd())).toEqual(parse(csv));
    expect(parse(csv.split("\n")[0]! + "\n")).toEqual([]);
  }
});

test("raw CSV rejects malformed headers, fields, ids, expiration, dates and overlong data", () => {
  for (const invalid of ["", raw.replace("source,ip", "origin,ip"), raw.replace("source,ip", '"source,ip"'), raw + "1,short\n",
    raw.replace("false,19606", "false,19606,extra"), raw.replace("2403,", "0,"), raw.replace("2403,", "9007199254740992,"),
    raw.replace("false,19606", "false,no"), raw.replace("false,19606", "maybe,19606"), raw.replace("59m57s", "not a duration"),
    raw.replace("59m57s", "1s!"), raw.replace("Ip:2001:db8::7", "Ip2001-db8--7"), raw.replace("Ip:2001:db8::7", "Ip:invalid"),
    raw.replace(",1,59m57s", ",-1,59m57s"), raw.replace('"quoted ""x"" range"', '"unclosed'),
    raw.replace('"quoted ""x"" range"', '"closed"oops'), raw.replace("ipv6 ban", "x".repeat(65537)), "x".repeat(8 * 1024 * 1024 + 1)]) {
    expect(() => parseRawDecisions(invalid)).toThrow();
  }
  for (const invalid of ["", bans.replace("scope,value", "scope,ip"), bans + "1,short\n", bans.replace("19606,", "bad,"),
    bans.replace("2026-11-11T06:14:01Z", "invalid"), bans.replace("2026-11-11T06:14:01Z", "2026-02-30T06:14:01Z")]) {
    expect(() => parseRawAlerts(invalid)).toThrow(); expect(() => countRawAlerts(invalid)).toThrow();
  }
  expect(parseRawDecisions(raw.replace("59m57s", "-1.5s"))[0]?.expiration).toBe("-1.5s");
  expect(parseRawDecisions(raw.replace("Ip:2001:db8::7", "As:1234"))[0]).toMatchObject({ scope: "As", value: "1234" });
});

test("raw queries validate every filter before spawn and use --flag=value argv", async () => {
  const calls: string[][] = [];
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv, options) {
      calls.push([...argv]); expect(options.maxOutputBytes).toBe(8 * 1024 * 1024);
      return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: argv[5] === "decisions" ? raw : bans,
        stderr: "", stdoutTruncated: false, stderrTruncated: false });
    },
  } });
  const prefix = ["/usr/local/bin/cscli", "-c", "/data/crowdsec/config.yaml", "-o", "raw"];
  expect(await cscli.decisionsRaw()).toHaveLength(7);
  expect(calls.at(-1)).toEqual([...prefix, "decisions", "list", "--limit=0"]);
  await cscli.decisionsRaw({ sinceSeconds: 86400, value: "2001:db8::7", type: "captcha", origin: "--help" });
  expect(calls.at(-1)).toEqual([...prefix, "decisions", "list", "--limit=0", "--since=86400s", "--value=2001:db8::7", "--type=captcha", "--origin=--help"]);
  for (const value of ["203.0.113.9", "198.51.100.0/24", "2001:db8::/64"]) {
    await cscli.decisionsRaw({ value, type: "ban", origin: "情境 'quoted', spaced" });
    expect(calls.at(-1)).toEqual([...prefix, "decisions", "list", "--limit=0", `--value=${value}`, "--type=ban", "--origin=情境 'quoted', spaced"]);
  }
  for (const type of ["ban", "captcha"] as const) {
    expect(await cscli.alertsRaw({ type, sinceSeconds: 30 })).toHaveLength(5);
    expect(calls.at(-1)).toEqual([...prefix, "alerts", "list", "--limit=0", `--type=${type}`, "--since=30s"]);
  }
  await cscli.alertsRaw({ type: "ban" });
  expect(calls.at(-1)).toEqual([...prefix, "alerts", "list", "--limit=0", "--type=ban"]);
  const before = calls.length;
  for (const sinceSeconds of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "1", null]) {
    expect(await cscli.decisionsRaw({ sinceSeconds } as DecisionsRawFilters).catch((error: unknown) => error)).toBeInstanceOf(Error);
    expect(await cscli.alertsRaw({ type: "ban", sinceSeconds } as AlertsRawFilters).catch((error: unknown) => error)).toBeInstanceOf(Error);
  }
  const invalid: unknown[] = [{ value: "--help" }, { value: "198.51.100.0/33" }, { value: "198.51.100.7\n" },
    { type: "allow" }, { type: "--help" }, { origin: "" }, { origin: "x".repeat(101) }, { extra: true },
    ...["\0", "\r", "\n", "\t", "\u007f", "\u0085", "\u202e"].map((char) => ({ origin: `x${char}y` }))];
  for (const input of invalid) expect(await cscli.decisionsRaw(input as DecisionsRawFilters).catch((error: unknown) => error)).toBeInstanceOf(Error);
  for (const input of [{}, { type: "allow" }, { type: "--help" }, { type: "ban", extra: true }]) {
    expect(await cscli.alertsRaw(input as AlertsRawFilters).catch((error: unknown) => error)).toBeInstanceOf(Error);
  }
  expect(calls).toHaveLength(before);
});

test("raw decisions and alerts propagate output caps, never partial lists or private process output", async () => {
  let truncated = true;
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv) { return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: truncated ? (argv[5] === "decisions" ? raw : bans) : "PRIVATE",
      stderr: "PRIVATE", stdoutTruncated: truncated, stderrTruncated: false }); },
  } });
  expect(await cscli.decisionsRaw().catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
  expect(await cscli.alertsRaw({ type: "ban" }).catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
  truncated = false;
  expect(await cscli.decisionsRaw().catch(String)).toContain("cscli decisions list returned invalid CSV");
  expect(await cscli.alertsRaw({ type: "ban" }).catch(String)).toContain("cscli alerts list returned invalid CSV");
});
