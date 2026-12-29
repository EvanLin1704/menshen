import { expect, test } from "bun:test";
import { AlertPageSchema, ProxyHostMutationResponseSchema, SecurityStatusSchema } from "@npc/shared";
import { createAlerts } from "./alerts";
import { securityFixture } from "./testing";
import { CliAlertsSchema, createCscli, CscliOutputLimitError } from "../crowdsec/cscli";
import { proxyInput } from "../hosts/testing";
import captured from "../crowdsec/fixtures/alerts.json";

type Fixture = Awaited<ReturnType<typeof securityFixture>>;
function proxy(f: Fixture, id: number, names: string[], enabled = true) {
  f.db.execute(`INSERT INTO proxy_hosts(id, domain_names, forward_scheme, forward_host, forward_port,
    enabled, owner_user_id, created_at, updated_at) VALUES (?, ?, 'http', '127.0.0.1', 80, ?, 1, ?, ?)`,
  [id, JSON.stringify(names), Number(enabled), f.now().toISOString(), f.now().toISOString()]);
}
function alertWith(...hosts: string[]) {
  const row = CliAlertsSchema.parse(captured)[0]!;
  return { ...row, events: hosts.map(value => ({ timestamp: row.created_at!, meta: [{ key: "target_fqdn", value }] })) };
}
async function identity(f: Fixture, row: ReturnType<typeof alertWith>) {
  const service = createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([row]) }, f.db);
  const alert = (await service.all())[0]!;
  return { hostId: alert.hostId, hostName: alert.hostName };
}
const unknown = { hostId: null, hostName: null };

test("captured native matched_zones normalize literal collection keys and reject ambiguous/unsafe targets", async () => {
  const f = await securityFixture();
  try {
    expect((await createAlerts(f.cli).all()).find((alert) => alert.id === 5)?.matchedTarget).toBe("REQUEST_HEADERS:User-Agent");
    const base = f.alerts[0]!;
    for (const [zones, expected] of [["ARGS.comment", "ARGS:comment"], ["ARGS.a.b,ARGS.a.b", "ARGS:a.b"],
      ["ARGS.a,ARGS.b", null], ["ARGS.a,pass", "ARGS:a"], ["ARGS.*", null], ["ARGS.x\n", null], ["TX.score", null],
      ["REQUEST_HEADERS.X-Foo", "REQUEST_HEADERS:X-Foo"]] as const) {
      const row = { ...base, events: [{ timestamp: f.now().toISOString(), meta: [{ key: "rule_name", value: "native_rule:941100" }, { key: "matched_zones", value: zones }] }] };
      expect((await createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([row]) }).all())[0]?.matchedTarget).toBe(expected);
    }
    expect((await createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([{ ...base, events: [] }]) }).all())[0]?.matchedTarget).toBeNull();
  } finally { f.cleanup(); }
});

test("alert API pages a newest-first 500 window and filters older matches before the window", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(), base = f.alerts[0]!;
    f.alerts.splice(0, f.alerts.length, ...Array.from({ length: 2500 }, (_, i) => ({ ...base, id: i + 1,
      scenario: i < 600 ? "older-matches" : "newer", source: { ip: i < 600 ? "203.0.113.7" : "198.51.100.7" },
      meta: [{ key: "display-only", value: "x".repeat(5000) }] })));
    expect(Buffer.byteLength(JSON.stringify(f.alerts))).toBeGreaterThan(8 * 1024 * 1024);
    const request = async (query: string) => AlertPageSchema.parse(await (await admin.request(`/security/alerts?${query}`)).json());
    const first = await request("perPage=100");
    expect(first).toMatchObject({ total: 500, truncated: true });
    expect(first.items[0]?.id).toBe(2500);
    const last = await request("perPage=100&page=5");
    expect(last.items.at(-1)?.id).toBe(2001);
    expect((await request("perPage=100&page=6")).items).toHaveLength(0);
    for (const query of ["ip=203.0.113.7", "scenario=older-matches", "ip=203.0.113.7&scenario=older-matches"]) {
      const filtered = await request(query);
      expect(filtered).toMatchObject({ total: 500, truncated: true });
      expect(filtered.items[0]?.id).toBe(600);
    }
    const stamp = base.created_at!;
    const exact = await request(`scenario=older-matches&from=${stamp}&to=${stamp}`);
    expect(exact).toMatchObject({ total: 500, truncated: true });
    expect(f.commands.at(-1)).toEqual(["alerts", "list", "--limit=500",
      `--since=${Math.ceil((f.now().getTime() - Date.parse(stamp)) / 1000) + 1}s`,
      `--until=${Math.floor((f.now().getTime() - Date.parse(stamp)) / 1000) - 1}s`, "--scenario=older-matches"]);
    f.alerts.splice(0, f.alerts.length, { ...base, id: 1, created_at: "2026-10-30T11:59:59.499Z" },
      { ...base, id: 2, created_at: "2026-10-30T11:59:59.500Z" }, { ...base, id: 3, created_at: "2026-10-30T11:59:59.501Z" });
    const inclusive = await request("from=2026-10-30T11:59:59.500Z&to=2026-10-30T11:59:59.500Z");
    expect(inclusive).toMatchObject({ total: 1, truncated: false });
    expect(inclusive.items[0]?.id).toBe(2);
    expect((await request("from=2026-10-31T00:00:00Z")).total).toBe(0);
    expect((await admin.request("/security/alerts?scenario=bad%0Ascenario")).status).toBe(400);
  } finally { f.cleanup(); }
});

test("500 oversized alerts retry once with 100 and preserve filters, exact checks and truncation", async () => {
  const rows = CliAlertsSchema.parse(captured), calls: string[][] = [];
  const base = { ...rows[0]!, meta: [{ key: "target_uri", value: JSON.stringify(["x".repeat(20000)]) }] };
  const cscli = createCscli({ paths: { cscliBinary: "/usr/local/bin/cscli", crowdsecDir: "/data/crowdsec" }, processes: {
    run(argv, options) {
      calls.push([...argv]);
      const limit = Number(argv.find((arg) => arg.startsWith("--limit="))?.slice(8));
      const stdout = JSON.stringify(Array.from({ length: limit }, (_, i) => ({ ...base, id: limit - i })));
      const cap = options.maxOutputBytes!;
      return Promise.resolve({ exitCode: 0, durationMs: 1, stdout: stdout.slice(0, cap), stderr: "",
        stdoutTruncated: Buffer.byteLength(stdout) > cap, stderrTruncated: false });
    },
  } });
  const service = createAlerts(cscli, undefined, () => new Date("2026-10-30T12:00:00Z"));
  const page = await service.list({ page: 1, perPage: 100, scenario: base.scenario, ip: "198.51.100.7",
    from: "2026-10-29T00:00:00Z", to: "2026-10-30T00:00:00Z" });
  expect(page).toMatchObject({ total: 100, truncated: true });
  expect(page.items).toHaveLength(100);
  expect(calls.map(argv => argv[7])).toEqual(["--limit=500", "--limit=100"]);
  expect(calls[0]?.slice(8)).toEqual(calls[1]?.slice(8));
  expect(calls[1]).toContain("--since=129601s");
  expect(calls[1]).toContain("--until=43199s");
  expect(page.items[0]?.appsec?.uri).toHaveLength(8192);
});

test("alert retry is limited to one output-cap failure, and an incomplete smaller window is not truncated", async () => {
  const f = await securityFixture();
  try {
    let calls = 0;
    const service = createAlerts({ ...f.cli, alertsQuery() {
      calls++;
      if (calls % 2) return Promise.reject(new CscliOutputLimitError());
      return Promise.resolve(CliAlertsSchema.parse(captured));
    } });
    expect(await service.list({ page: 1, perPage: 100 })).toMatchObject({ total: 2, truncated: false });
    expect(calls).toBe(2);
    const failed = createAlerts({ ...f.cli, alertsQuery() { calls++; return Promise.reject(new Error("ordinary failure")); } });
    expect(await failed.list({ page: 1, perPage: 100 }).catch(String)).toContain("ordinary failure");
    expect(calls).toBe(3);
    const capped = createAlerts({ ...f.cli, alertsQuery() { calls++; return Promise.reject(new CscliOutputLimitError()); } });
    expect(await capped.list({ page: 1, perPage: 100 }).catch((error: unknown) => error)).toBeInstanceOf(CscliOutputLimitError);
    expect(calls).toBe(5);
  } finally { f.cleanup(); }
});

test("status gets alertsLast24h from the raw counter at retained volume without a JSON alert read", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    f.setAlertCount(5000);
    f.commands.length = 0;
    const response = await admin.request("/security/status");
    expect(response.status).toBe(200);
    expect(SecurityStatusSchema.parse(await response.json()).alertsLast24h).toBe(5000);
    expect(f.commands.filter(args => args[0] === "alerts")).toEqual([["alerts", "list", "--limit=0", "--since=86400s"]]);
  } finally { f.cleanup(); }
});

test("ban scenario alerts name the host from target_host and the URI from target_uri (L1)", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["display.test", "acceptance.test"]);
    const base = CliAlertsSchema.parse(captured)[0]!;
    const row = { ...base, meta: [], events: [1, 2].map(() => ({ timestamp: base.created_at!, meta: [
      { key: "target_host", value: "Acceptance.test:443" }, { key: "target_uri", value: "/.env" }, { key: "rule_name", value: "crowdsecurity/vpatch-env-access" }] })) };
    const alert = (await createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([row]) }, f.db).all())[0]!;
    expect(alert).toMatchObject({ hostId: 10, hostName: "display.test" });
    expect(alert.appsec).toMatchObject({ uri: "/.env", matchedRules: ["crowdsecurity/vpatch-env-access"] });
  } finally { f.cleanup(); }
});
test("captured AppSec target_fqdn maps case and port to current enabled proxy hosts", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["display.test", "acceptance.test"]);
    const alerts = await createAlerts(f.cli, f.db).all();
    expect(alerts).toHaveLength(2);
    for (const alert of alerts) expect(alert).toMatchObject({ hostId: 10, hostName: "display.test" });
    expect(alerts[0]?.appsec?.matchedRules).toContain("native_rule:944150");
    const filtered = await createAlerts(f.cli, f.db).list({ page: 1, perPage: 1, ip: "198.51.100.7" });
    expect(filtered.items[0]?.hostId).toBe(10); expect(filtered.total).toBe(2);
    f.db.execute("UPDATE proxy_hosts SET enabled = 0 WHERE id = 10");
    expect((await createAlerts(f.cli, f.db).all())[0]).toMatchObject(unknown);
    f.db.execute("DELETE FROM proxy_hosts WHERE id = 10");
    expect((await createAlerts(f.cli, f.db).all())[0]).toMatchObject(unknown);
  } finally { f.cleanup(); }
});

test("host matching uses exact names, longest wildcard and nginx multi-label wildcard semantics", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["*.example.test"]);
    proxy(f, 20, ["*.sub.example.test"]);
    proxy(f, 30, ["exact.sub.example.test"]);
    proxy(f, 40, ["disabled.example.test"], false);
    for (const [name, id] of [
      ["www.example.test", 10], ["deep.www.example.test", 10], ["sub.example.test", 10],
      ["www.sub.example.test", 20], ["deep.www.sub.example.test", 20], ["exact.sub.example.test", 30],
      ["EXACT.SUB.EXAMPLE.TEST.:18443", 30], ["disabled.example.test", 10],
      ["example.test", null], ["notexample.test", null], ["www.example.test.evil", null],
    ] as const) expect((await identity(f, alertWith(name))).hostId).toBe(id);
  } finally { f.cleanup(); }
});

test("non-proxy exact and wildcard hosts shadow proxy wildcards instead of receiving exclusions", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["*.example.test"]);
    f.db.execute(`INSERT INTO dead_hosts(domain_names, owner_user_id, created_at, updated_at)
      VALUES (?, 1, ?, ?)`, [JSON.stringify(["dead.example.test", "*.dead.example.test"]), f.now().toISOString(), f.now().toISOString()]);
    f.db.execute(`INSERT INTO redirection_hosts(domain_names, forward_scheme, forward_domain_name, forward_http_code,
      owner_user_id, created_at, updated_at) VALUES (?, 'https', 'target.test', 301, 1, ?, ?)`,
    [JSON.stringify(["redirect.example.test"]), f.now().toISOString(), f.now().toISOString()]);
    f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.admin_host'", [JSON.stringify({
      enabled: true, domainName: "admin.example.test", certificateId: 1, allowCidrs: [], clientCaCertificateId: null, http3: false,
    })]);
    for (const name of ["dead.example.test", "sub.dead.example.test", "redirect.example.test", "admin.example.test"])
      expect(await identity(f, alertWith(name))).toEqual(unknown);
    expect((await identity(f, alertWith("other.example.test"))).hostId).toBe(10);
  } finally { f.cleanup(); }
});

test("only valid host authorities can match; URIs and arbitrary headers never select a host", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["acceptance.test"]);
    for (const value of ["acceptance.test", "ACCEPTANCE.TEST", "acceptance.test.", "acceptance.test:80", "acceptance.test.:65535"])
      expect((await identity(f, alertWith(value))).hostId).toBe(10);
    for (const value of ["", " acceptance.test", "acceptance.test ", "acceptance.test\n", "acceptance.test\r\n", "acceptance.test\0",
      "https://acceptance.test/", "acceptance.test/path", "evil@acceptance.test", "acceptance.test@evil", "acceptance.test#evil",
      "acceptance.test?x=y", "acceptance.test,evil.test", "acceptance.test.evil", "acceptance.test..", "acceptance..test",
      "acceptance.test:0", "acceptance.test:65536", "acceptance.test:-1", "acceptance.test:443:80", "acceptance.test:abc",
      "acceptance.test:", "*.acceptance.test", "[acceptance.test]", "аcceptance.test", "acceptance%2etest"])
      expect(await identity(f, alertWith(value))).toEqual(unknown);
    const row = alertWith();
    row.meta = [{ key: "target_uri", value: '["https://acceptance.test/"]' }, { key: "target_fqdn", value: "acceptance.test" }];
    row.events = [{ timestamp: row.created_at!, meta: [
      { key: "uri", value: "https://acceptance.test/" }, { key: "http_host", value: "acceptance.test" },
      { key: "Host", value: "acceptance.test" }, { key: "X-Forwarded-Host", value: "acceptance.test" },
    ] }];
    expect(await identity(f, row)).toEqual(unknown);
  } finally { f.cleanup(); }
});

test("every event must resolve to the same host; aliases agree but ambiguous and missing values stay unknown", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 10, ["one.test", "alias.test"]); proxy(f, 20, ["two.test"]);
    expect((await identity(f, alertWith("one.test", "ALIAS.TEST:443"))).hostId).toBe(10);
    for (const hosts of [[], ["one.test", "two.test"], ["one.test", "missing.test"], ["one.test", ""]])
      expect(await identity(f, alertWith(...hosts))).toEqual(unknown);
    const partial = alertWith("one.test"); partial.events.push({ timestamp: partial.created_at!, meta: [] });
    expect(await identity(f, partial)).toEqual(unknown);
    const duplicate = alertWith("one.test"); duplicate.events[0]!.meta.push({ key: "target_fqdn", value: "two.test" });
    expect(await identity(f, duplicate)).toEqual(unknown);
    proxy(f, 30, ["one.test"]);
    expect(await identity(f, alertWith("one.test"))).toEqual(unknown);
  } finally { f.cleanup(); }
});

test("wired alerts API returns the configured host and stops preselection when it is disabled", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    const response = await admin.request("/proxy-hosts", "POST", { ...proxyInput, domainNames: ["acceptance.test"] });
    expect(response.status).toBe(201);
    const { item } = ProxyHostMutationResponseSchema.parse(await response.json());
    const alerts = AlertPageSchema.parse(await (await admin.request("/security/alerts")).json());
    for (const alert of alerts.items) expect(alert).toMatchObject({ hostId: item.id, hostName: "acceptance.test" });
    f.db.execute("UPDATE proxy_hosts SET enabled = 0 WHERE id = ?", [item.id]);
    const disabled = AlertPageSchema.parse(await (await admin.request("/security/alerts")).json());
    for (const alert of disabled.items) expect(alert).toMatchObject(unknown);
  } finally { f.cleanup(); }
});

test("evidence keeps rule, parameters, score and mode of WAF alerts, and leaves out alerts of other engines", async () => {
  const f = await securityFixture();
  try {
    proxy(f, 7, ["acceptance.test"]);
    const evidence = await createAlerts(f.cli, f.db, f.now).evidence({ page: 1, perPage: 100 });
    expect(evidence.truncated).toBe(false);
    const traversal = evidence.items.find((item) => item.id === 4)!;
    expect(traversal).toMatchObject({ at: "2026-10-29T18:05:38.000Z", sourceIp: "198.51.100.7", host: { kind: "proxy", id: 7 }, method: "GET", uri: "/?file=../../../../etc/passwd", blocked: false, score: 50 });
    expect(traversal.rules.find((rule) => rule.name === "native_rule:930100")).toEqual({ name: "native_rule:930100", targets: ["ARGS:file"], elsewhere: true });
    const base = f.alerts.find((row) => row.id === 4)!, plain = { ...base, id: 90, meta: [], events: [], scenario: "crowdsecurity/ssh-bf" };
    const inBand = { ...base, id: 91, message: "WAF block: anomaly score block", scenario: "anomaly score block: sql_injection: 5, anomaly: 5, " };
    const read = createAlerts({ ...f.cli, alertsQuery: () => Promise.resolve([plain, inBand]) }, f.db, f.now);
    expect((await read.evidence({ page: 1, perPage: 100 })).items.map((item) => [item.id, item.blocked, item.score])).toEqual([[91, true, 5]]);
    expect((await read.evidence({ page: 1, perPage: 100, ip: "198.51.100.8" })).items).toEqual([]);
    expect((await read.evidence({ page: 1, perPage: 100, from: "2026-10-29T18:05:39.000Z" })).items).toEqual([]);
  } finally { f.cleanup(); }
});
