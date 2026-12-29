import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { migrateCore } from "../main";
import { migrateNginx } from "./migration";
import { createHostModelRepository } from "./model";
import { hashPassword } from "./htpasswd";
import { renderGeneration } from "./render";
import { httpSecurity, proxySecurity, securitySettings } from "./fixtures";
import hostsSql from "../../migrations/0004_nginx_hosts.sql" with { type: "text" };

test("migration/repository maps all host types, booleans, settings, ordered locations and private access-list hashes", async () => {
  const f = createTestLayout();
  const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
  try {
    migrateCore(db); migrateNginx(db); migrateNginx(db);
    const repository = createHostModelRepository(db);
    expect(repository.defaultSite()).toEqual({ mode: "close_444" });
    expect(repository.publicHttpsPort()).toBe(443);
    const date = "2026-10-29T00:00:00Z";
    db.execute("INSERT INTO access_lists(id,name,satisfy_any,pass_auth,owner_user_id,created_at,updated_at) VALUES (1,'Private',1,0,1,?,?)", [date, date]);
    db.execute("INSERT INTO access_list_auth(access_list_id,username,password_hash) VALUES (1,'tester',?)", [await hashPassword("test-password-123")]);
    db.execute("INSERT INTO access_list_clients(access_list_id,address,directive) VALUES (1,'127.0.0.1','allow'),(1,'::1','deny')");
    db.execute("INSERT INTO proxy_hosts(id,domain_names,forward_scheme,forward_host,forward_port,access_list_id,owner_user_id,created_at,updated_at) VALUES (1,'[\"proxy.test\"]','http','127.0.0.1',80,1,1,?,?)", [date, date]);
    db.execute("INSERT INTO proxy_hosts(id,domain_names,forward_scheme,forward_host,forward_port,enabled,owner_user_id,created_at,updated_at) VALUES (2,'[\"disabled.test\"]','http','localhost',80,0,1,?,?)", [date, date]);
    db.execute("INSERT INTO proxy_host_locations(proxy_host_id,position,path,forward_scheme,forward_host,forward_port) VALUES (1,1,'/second','https','::1',443),(1,0,'/first','http','localhost',80)");
    db.execute("INSERT INTO redirection_hosts(domain_names,forward_scheme,forward_domain_name,forward_http_code,owner_user_id,created_at,updated_at) VALUES ('[\"redirect.test\"]','auto','example.test',302,1,?,?)", [date, date]);
    db.execute("INSERT INTO dead_hosts(domain_names,owner_user_id,created_at,updated_at) VALUES ('[\"dead.test\"]',1,?,?)", [date, date]);
    db.execute("INSERT INTO streams(incoming_port,forwarding_host,forwarding_port,tcp_forwarding,udp_forwarding,owner_user_id,created_at,updated_at) VALUES (19000,'::1',19001,1,1,1,?,?)", [date, date]);
    const model = repository.load();
    expect(model.proxyHosts).toHaveLength(1);
    expect(model.proxyHosts[0]?.locations.map((location) => location.path)).toEqual(["/first", "/second"]);
    expect(model.proxyHosts[0]?.enabled).toBe(true);
    expect(model.proxyHosts[0]).toMatchObject(proxySecurity);
    expect(model.redirectionHosts[0]).toMatchObject(httpSecurity);
    expect(model.deadHosts[0]).toMatchObject(httpSecurity);
    expect(model.settings.security).toEqual(securitySettings);
    expect(model.redirectionHosts[0]?.forwardHttpCode).toBe(302);
    expect(model.deadHosts[0]?.certificateId).toBeNull();
    expect(model.streams[0]?.udpForwarding).toBe(true);
    expect(model.accessLists[0]?.auth[0]?.passwordHash).toStartWith("$2b$10$");
    expect(model.accessLists[0]?.clients.map((entry) => entry.directive)).toEqual(["allow", "deny"]);
    expect(renderGeneration(model).has("http/proxy-1.conf")).toBe(true);
    db.execute("UPDATE proxy_hosts SET forward_host = ? WHERE id = 1", ['localhost; return 200 "bad"']);
    expect(() => repository.load()).toThrow();
    db.execute("DELETE FROM proxy_hosts WHERE id = 1");
    expect(db.query("SELECT * FROM proxy_host_locations")).toEqual([]);
    db.execute("DELETE FROM access_lists WHERE id = 1");
    expect(db.query("SELECT * FROM access_list_auth")).toEqual([]);
    expect(db.query("SELECT * FROM access_list_clients")).toEqual([]);
  } finally { db.close(); f.cleanup(); }
});

test("0006 upgrades existing P1 rows, constrains security enums, and cascades WAF exclusions", () => {
  const f = createTestLayout();
  const db = openDatabase(join(f.config.dataDir, "npc.sqlite"), f.files);
  try {
    migrateCore(db); db.migrate([{ name: "0004_nginx_hosts.sql", sql: hostsSql }]);
    const date = "2026-10-29T00:00:00Z";
    db.execute("INSERT INTO proxy_hosts(domain_names,forward_scheme,forward_host,forward_port,owner_user_id,created_at,updated_at) VALUES ('[\"old.test\"]','http','127.0.0.1',80,1,?,?)", [date, date]);
    migrateNginx(db); migrateNginx(db);
    const repository = createHostModelRepository(db);
    expect(repository.listEnabledProxyHosts()[0]).toMatchObject({ ...proxySecurity, domainNames: ["old.test"] });
    db.execute(`UPDATE proxy_hosts SET waf_mode = 'block', waf_remediation = 'captcha', waf_body_inspection = 0,
      rate_limit_preset = 'strict', header_preset = 'custom', custom_csp = 'default-src https:', hsts_preload = 1,
      geo_mode = 'allow', geo_countries = '["TW","US"]', forward_auth_url = 'https://auth.test:443/check', proxy_protocol_out = 1 WHERE id = 1`);
    expect(repository.listEnabledProxyHosts()[0]).toMatchObject({ wafMode: "block", wafRemediation: "captcha", wafBodyInspection: false,
      rateLimitPreset: "strict", headerPreset: "custom", customCsp: "default-src https:", hstsPreload: true,
      geoMode: "allow", geoCountries: ["TW", "US"], forwardAuthUrl: "https://auth.test:443/check", proxyProtocolOut: true });
    for (const column of ["waf_mode", "waf_remediation", "rate_limit_preset", "header_preset", "geo_mode"]) {
      expect(() => db.execute(`UPDATE proxy_hosts SET ${column} = 'invalid' WHERE id = 1`)).toThrow();
    }
    expect(() => db.execute("UPDATE proxy_hosts SET geo_countries = 'invalid' WHERE id = 1")).toThrow();
    for (const column of ["waf_body_inspection", "hsts_preload", "proxy_protocol_out"]) {
      expect(() => db.execute(`UPDATE proxy_hosts SET ${column} = 2 WHERE id = 1`)).toThrow();
    }
    db.execute("INSERT INTO waf_exclusions(proxy_host_id,kind,value,created_at) VALUES (1,'path','/health',?)", [date]);
    expect(db.query("SELECT note FROM waf_exclusions")).toEqual([{ note: "" }]);
    expect(() => db.execute("INSERT INTO waf_exclusions(proxy_host_id,kind,value,created_at) VALUES (1,'invalid','x',?)", [date])).toThrow();
    expect(() => db.execute("INSERT INTO waf_exclusions(proxy_host_id,kind,value,created_at) VALUES (999,'path','/x',?)", [date])).toThrow();
    db.execute("DELETE FROM proxy_hosts WHERE id = 1");
    expect(db.query("SELECT * FROM waf_exclusions")).toEqual([]);
  } finally { db.close(); f.cleanup(); }
});

test("standalone engine migration applies the certificate prerequisite before 0004 and 0006", () => {
  const f = createTestLayout();
  const db = openDatabase(join(f.config.dataDir, "probe.sqlite"), f.files);
  try {
    db.migrate(); migrateNginx(db); migrateNginx(db);
    expect(db.query("SELECT name FROM schema_migrations ORDER BY rowid").map((row) => row.name)).toEqual([
      "0001_init.sql", "0003_certificates.sql", "0004_nginx_hosts.sql", "0006_security.sql", "0015_stream_protection.sql", "0017_waf_tuning.sql", "0021_health_checks.sql",
    ]);
    expect(createHostModelRepository(db).load().settings.security).toEqual(securitySettings);
  } finally { db.close(); f.cleanup(); }
});

test("stream protection migration preserves existing rows with defaults and repository decodes fields", () => {
  const f = createTestLayout(), db = openDatabase(join(f.config.dataDir, "old.sqlite"), f.files);
  try {
    db.migrate(); db.migrate([{ name: "0004_nginx_hosts.sql", sql: hostsSql }]);
    const date = "2026-11-11T00:00:00Z";
    db.execute("INSERT INTO streams(incoming_port,forwarding_host,forwarding_port,tcp_forwarding,udp_forwarding,owner_user_id,created_at,updated_at) VALUES (19022,'localhost',22,1,1,1,?,?)", [date, date]);
    migrateNginx(db); migrateNginx(db);
    const repository = createHostModelRepository(db);
    expect(repository.listEnabledStreams()[0]).toMatchObject({ incomingPort: 19022, allowedSources: [], crowdsecBans: true, geoMode: "off", geoCountries: [], healthCheck: false });
    db.execute("UPDATE streams SET allowed_sources = '[\"::1\",\"192.0.2.0/24\"]', crowdsec_bans = 0");
    expect(repository.listEnabledStreams()[0]).toMatchObject({ allowedSources: ["::1", "192.0.2.0/24"], crowdsecBans: false });
    expect(() => db.execute("UPDATE streams SET crowdsec_bans = 2")).toThrow();
    db.execute("UPDATE streams SET geo_mode = 'allow', geo_countries = '[\"TW\",\"US\"]'");
    expect(repository.listEnabledStreams()[0]).toMatchObject({ geoMode: "allow", geoCountries: ["TW", "US"] });
    expect(() => db.execute("UPDATE streams SET geo_mode = 'invalid'")).toThrow();
    db.execute("UPDATE streams SET geo_countries = '[]'"); expect(() => repository.listEnabledStreams()).toThrow();
    db.execute("UPDATE streams SET geo_mode = 'off'");
    db.execute("UPDATE streams SET allowed_sources = '[\"all\"]'");
    expect(() => repository.listEnabledStreams()).toThrow();
  } finally { db.close(); f.cleanup(); }
});
