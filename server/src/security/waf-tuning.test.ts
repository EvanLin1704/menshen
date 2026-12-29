import { expect, test } from "bun:test";
import { join } from "node:path";
import { ProxyHostInputSchema, ProxyHostMutationResponseSchema, WafCatalogueSchema, WafExclusionMutationResponseSchema, WafExclusionInputSchema } from "@npc/shared";
import { securityFixture } from "./testing";
import { proxyInput } from "../hosts/testing";
import { createHostModelRepository } from "../nginx/model";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createWafCatalogue } from "./waf-catalogue";
import { createAlerts } from "./alerts";
import { createAppsecRules } from "./appsecRules";
import { createCrsCatalogue } from "../crowdsec/crs-catalogue";
import { exclusionRow } from "../crowdsec/exclusions";
import hostsSql from "../../migrations/0004_nginx_hosts.sql" with { type: "text" };
import certsSql from "../../migrations/0003_certificates.sql" with { type: "text" };
import securitySql from "../../migrations/0006_security.sql" with { type: "text" };
import healthSql from "../../migrations/0021_health_checks.sql" with { type: "text" };
import tuningSql from "../../migrations/0017_waf_tuning.sql" with { type: "text" };

test("0017 preserves legacy rows, exclusion identities and sequence, validates bounds and cascades", () => {
  const f = createTestLayout(), db = openDatabase(join(f.config.dataDir, "old.sqlite"), f.files);
  try {
    db.migrate(); db.migrate([{ name: "0003_certificates.sql", sql: certsSql }, { name: "0004_nginx_hosts.sql", sql: hostsSql }, { name: "0006_security.sql", sql: securitySql }]);
    db.execute(`INSERT INTO proxy_hosts(domain_names,forward_scheme,forward_host,forward_port,owner_user_id,created_at,updated_at)
      VALUES ('["old.test"]','http','localhost',80,1,'2026-11-20T00:00:00Z','2026-11-20T00:00:00Z')`);
    db.execute("INSERT INTO waf_exclusions VALUES (4,1,'path','/safe','keep','2026-11-20T00:00:00Z'),(99,1,'rule_id','941100','','2026-11-20T00:00:00Z')");
    db.execute("DELETE FROM waf_exclusions WHERE id=99");
    const before = db.query("SELECT * FROM waf_exclusions");
    db.migrate([{ name: "0017_waf_tuning.sql", sql: tuningSql }]); db.migrate([{ name: "0017_waf_tuning.sql", sql: tuningSql }]);
    expect(db.query("SELECT * FROM waf_exclusions")).toEqual(before);
    db.migrate([{ name: "0021_health_checks.sql", sql: healthSql }]);
    expect(createHostModelRepository(db).listEnabledProxyHosts()[0]).toMatchObject({ wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null, healthCheck: false, healthCheckPath: "/" });
    for (const [column, value] of [["waf_paranoia_level", 0], ["waf_paranoia_level", 5], ["waf_anomaly_threshold", 2], ["waf_anomaly_threshold", 101], ["waf_disabled_categories", "{}"]] as const) {
      expect(() => db.execute(`UPDATE proxy_hosts SET ${column} = ?`, [value])).toThrow();
    }
    db.execute(`INSERT INTO waf_exclusions(proxy_host_id,kind,value,created_at) VALUES (1,'target','{"ruleId":null,"target":"ARGS:comment"}','2026-11-20T00:00:00Z')`);
    expect(exclusionRow(db.query("SELECT * FROM waf_exclusions WHERE kind='target'")[0]!)).toMatchObject({ id: 100, kind: "target", ruleId: null, target: "ARGS:comment" });
    expect(db.query("PRAGMA foreign_key_check")).toEqual([]);
    db.execute("DELETE FROM proxy_hosts WHERE id=1"); expect(db.query("SELECT * FROM waf_exclusions")).toEqual([]);
  } finally { db.close(); f.cleanup(); }
});
test("host tuning and target exclusions retain write roles/ownership, strict validation, audit and repository fields", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const role of ["operator", "viewer"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    const operator = await f.identity("operator@example.test"), viewer = await f.identity("viewer@example.test");
    const response = await operator.request("/proxy-hosts", "POST", { ...proxyInput, wafMode: "block", wafParanoiaLevel: 3,
      wafDisabledCategories: ["sqli", "sqli", "java"], wafAnomalyThreshold: 10 });
    expect(response.status).toBe(201);
    const { item } = ProxyHostMutationResponseSchema.parse(await response.json());
    expect(item).toMatchObject({ wafParanoiaLevel: 3, wafDisabledCategories: ["sqli", "java"], wafAnomalyThreshold: 10 });
    expect(createHostModelRepository(f.db).listEnabledProxyHosts()[0]).toEqual(item);
    const body = { kind: "target", ruleId: "941100", target: "ARGS:comment", note: "test" };
    expect((await viewer.request(`/proxy-hosts/${item.id}/waf-exclusions`, "POST", body)).status).toBe(403);
    const other = ProxyHostMutationResponseSchema.parse(await (await admin.request("/proxy-hosts", "POST", { ...proxyInput, domainNames: ["other.test"] })).json()).item;
    expect((await operator.request(`/proxy-hosts/${other.id}/waf-exclusions`, "POST", body)).status).toBe(403);
    for (const ruleId of ["941100", null]) {
      const created = await operator.request(`/proxy-hosts/${item.id}/waf-exclusions`, "POST", { ...body, ruleId });
      expect(created.status).toBe(201);
      const exclusion = WafExclusionMutationResponseSchema.parse(await created.json()).item;
      expect(exclusion).toMatchObject({ kind: "target", ruleId, target: "ARGS:comment" });
      expect(exclusion).not.toHaveProperty("value");
      expect((await operator.request(`/proxy-hosts/${item.id}/waf-exclusions`, "POST", { ...body, ruleId })).status).toBe(409);
      expect((await viewer.request(`/proxy-hosts/${item.id}/waf-exclusions`)).status).toBe(200);
    }
    for (const patch of [{ wafParanoiaLevel: 0 }, { wafParanoiaLevel: 5 }, { wafAnomalyThreshold: 2 }, { wafAnomalyThreshold: 101 }, { wafDisabledCategories: ["unknown"] }]) {
      expect((await operator.request(`/proxy-hosts/${item.id}`, "PATCH", { ...proxyInput, ...patch })).status).toBe(400);
    }
    for (const target of ["ARGS:*", "ARGS:/comment/", "ARGS:comment,pass", "ARGS:comment\n", "TX:x", "ARGS:" + "a".repeat(129)]) {
      expect((await operator.request(`/proxy-hosts/${item.id}/waf-exclusions`, "POST", { ...body, target })).status).toBe(400);
    }
    expect(f.db.query("SELECT id FROM audit_log WHERE action='security.waf-exclusions.create'")).toHaveLength(2);
    expect((await viewer.request("/security/waf/catalogue")).status).toBe(200);
    expect((await f.raw("/security/waf/catalogue")).status).toBe(401);
    expect((await viewer.request("/security/waf/catalogue?extra=1")).status).toBe(400);
    const reset = ProxyHostMutationResponseSchema.parse(await (await operator.request(`/proxy-hosts/${item.id}`, "PATCH", proxyInput)).json()).item;
    expect(reset).toMatchObject({ wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null });
  } finally { f.cleanup(); }
});
test("catalogue counts alerts once per category/rule in the bounded 24h window and derives CVEs", async () => {
  const f = await securityFixture();
  try {
    const root = join(f.config.crowdsecDir, "data"); f.files.mkdir(root);
    f.files.writeText(join(root, "REQUEST-941-XSS.conf"), `SecAction "id:941100,tag:'paranoia-level/1',ver:'OWASP_CRS/4.0.0-rc1'"\nSecAction "id:941101,tag:'paranoia-level/2'"`);
    const base = f.alerts[0]!, at = f.now();
    const row = { ...base, events: [], meta: [{ key: "name", value: JSON.stringify(["native_rule:941100", "native_rule:941101", "crowdsecurity/vpatch-CVE-2024-12345", "crowdsecurity/generic-test"]) }] };
    f.alerts.splice(0, f.alerts.length, { ...row, id: 1, created_at: new Date(at.getTime() - 86400000).toISOString() },
      { ...row, id: 2, created_at: new Date(at.getTime() - 86400001).toISOString() }, { ...row, id: 3, created_at: at.toISOString() },
      { ...row, id: 4, created_at: new Date(at.getTime() + 1).toISOString() });
    const rules = createAppsecRules({ ...f.cli, appsecRulesList: () => Promise.resolve({ "appsec-rules": [
      { name: "crowdsecurity/vpatch-CVE-2024-12345", description: "CVE-2023-1234 and cve-2024-12345", tags: ["CVE-2025-1234567"] },
      { name: "crowdsecurity/generic-test", description: "generic" }, { name: "crowdsecurity/base-config" },
    ] }) }, f.now);
    const catalogue = createWafCatalogue({ rules, crs: createCrsCatalogue(f.files, () => root), alerts: createAlerts(f.cli, f.db, f.now), paranoiaLevel: () => 3, now: f.now });
    const result = WafCatalogueSchema.parse(await catalogue.read());
    expect(result).toMatchObject({ paranoiaLevel: 3, crsVersion: "4.0.0-rc1", hitsTruncated: false, generatedAt: at.toISOString() });
    expect(result.categories.find((category) => category.key === "xss")).toEqual({ key: "xss", rules: { pl1: 1, pl2: 1, pl3: 0, pl4: 0 }, hits24h: 2 });
    expect(result.virtualPatches).toEqual([{ name: "crowdsecurity/vpatch-CVE-2024-12345", description: "CVE-2023-1234 and cve-2024-12345",
      cves: ["CVE-2023-1234", "CVE-2024-12345", "CVE-2025-1234567"], hits24h: 2 }]);
    expect(result.genericRules[0]?.hits24h).toBe(2);
    f.alerts.splice(0, f.alerts.length, ...Array.from({ length: 600 }, (_, id) => ({ ...row, id: id + 1, created_at: at.toISOString() })));
    const capped = await catalogue.read(); expect(capped.hitsTruncated).toBe(true);
    expect(capped.categories.find((category) => category.key === "xss")?.hits24h).toBe(500);
    expect(f.commands.filter((args) => args[0] === "alerts").every((args) => args.includes("--limit=500") && args.includes("--since=86401s"))).toBe(true);
  } finally { f.cleanup(); }
});
test("target input and tuning defaults stay explicit at their shared boundary", () => {
  expect(ProxyHostInputSchema.parse(proxyInput)).toMatchObject({ wafParanoiaLevel: null, wafDisabledCategories: [], wafAnomalyThreshold: null });
  expect(WafExclusionInputSchema.parse({ kind: "target", ruleId: null, target: "REQUEST_COOKIES_NAMES:a.b-c_1" })).toEqual({ kind: "target", ruleId: null, target: "REQUEST_COOKIES_NAMES:a.b-c_1", note: "" });
  expect(WafExclusionInputSchema.safeParse({ kind: "target", ruleId: null, target: "ARGS:x", value: "x" }).success).toBe(false);
});
