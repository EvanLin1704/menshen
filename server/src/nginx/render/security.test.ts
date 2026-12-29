import { expect, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../../adapters/fs";
import { renderGeneration } from ".";
import { goldenModels, proxyModel } from "../fixtures";
import { securityModels, serverCertificate } from "./security.fixtures";

for (const [name, model] of securityModels()) test(`security golden: ${name}`, () => {
  const path = join(import.meta.dir, "__golden__", `security-${name}.json`);
  const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
  expect(JSON.stringify([...renderGeneration(model)], null, 2) + "\n").toBe(files.readText(path));
  expect([...renderGeneration(structuredClone(model))]).toEqual([...renderGeneration(model)]);
});

test("security injection attempts fail at the renderer boundary", () => {
  for (const customCsp of ["default-src 'self'", 'x"; return 200;', "x\nadd_header X y;", "x\r", "x\0", "x\t", "x".repeat(4097)]) {
    const model = proxyModel(); Object.assign(model.proxyHosts[0]!, { headerPreset: "custom", customCsp });
    expect(() => renderGeneration(model)).toThrow();
  }
  for (const country of ["tw", "ZZ", "TW;", "US\n", "${host}", 'T"']) {
    const model = proxyModel(); Object.assign(model.proxyHosts[0]!, { geoMode: "deny", geoCountries: [country] });
    expect(() => renderGeneration(model)).toThrow();
  }
  for (const forwardAuthUrl of ["http://auth.test/$uri", "http://auth.test/a;b", 'http://auth.test/"x', "http://auth.test/\nx", "https://user:password@auth.test/"]) {
    const model = proxyModel(); model.proxyHosts[0]!.forwardAuthUrl = forwardAuthUrl;
    expect(() => renderGeneration(model)).toThrow();
  }
  for (const cidr of ["0.0.0.0/0;", "127.0.0.1\n", "$remote_addr"]) {
    const model = proxyModel(); model.settings.security.trustedProxies.manual = [cidr];
    expect(() => renderGeneration(model)).toThrow();
  }
});

test("HSTS preload requires TLS, HSTS and includeSubDomains", () => {
  for (const hstsEnabled of [false, true]) for (const hstsSubdomains of [false, true]) {
    const model = proxyModel(); Object.assign(model.proxyHosts[0]!, { hstsPreload: true, hstsEnabled, hstsSubdomains });
    const result = renderGeneration(model).get("http/proxy-1.conf") ?? "";
    expect(result.includes("; preload")).toBe(hstsEnabled && hstsSubdomains);
  }
});

test("missing/disabled GeoIP skips country directives and preserves host data", () => {
  const model = securityModels().get("geo-missing")!;
  const before = structuredClone(model);
  expect([...renderGeneration(model).values()].join("")).not.toMatch(/\$npc_geo_/);
  expect(model).toEqual(before);
  model.geoipAvailable = true; model.settings.security.geoip.enabled = false;
  expect([...renderGeneration(model).values()].join("")).not.toMatch(/\$npc_geo_/);
});

test("nginx HTTP upstream PROXY protocol fails explicitly rather than emitting an invalid directive", () => {
  const model = proxyModel(); model.proxyHosts[0]!.proxyProtocolOut = true;
  const path = join(import.meta.dir, "__golden__", "security-proxy-protocol-out.json");
  const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
  expect(() => renderGeneration(model)).toThrow(JSON.parse(files.readText(path)) as string);
});

test("forward-auth cannot be bypassed by an access list's satisfy-any policy", () => {
  const model = goldenModels().get("proxy-access-any-pass-auth")!;
  model.proxyHosts[0]!.forwardAuthUrl = "http://127.0.0.1:81/verify";
  expect(() => renderGeneration(model)).toThrow("authentication bypass");
});

test("mTLS rejects missing or server-kind CA references and prevents cleartext bypass", () => {
  const model = securityModels().get("mtls")!;
  const output = renderGeneration(model).get("http/proxy-1.conf") ?? "";
  expect(output).toContain('return 301 "https://$host:18443$request_uri";');
  expect(output).toContain("ssl_verify_client on;");
  model.certificates = [];
  expect(() => renderGeneration(model)).toThrow("client CA");
  model.certificates = [{ ...serverCertificate, id: 4 }];
  expect(() => renderGeneration(model)).toThrow("client CA");
});

test("admin-only HTTP/3 gives reuseport exclusively to the fallback listener", () => {
  const model = securityModels().get("admin-hardened")!;
  const output = [...renderGeneration(model).values()].join("");
  expect(output.match(/reuseport/g)).toHaveLength(1);
  expect(output).toContain('h3=":18443"');
  model.settings.security.adminHost.certificateId = 4;
  expect(() => renderGeneration(model)).toThrow("server certificate");
});

test("default goldens consistently declare the JSON log before its access_log", () => {
  const log = renderGeneration(proxyModel()).get("http/00-default.conf")!.split("map $http_upgrade")[0]!;
  expect(log.indexOf("log_format npc_json")).toBeLessThan(log.indexOf("access_log /dev/$npc_stdout npc_json;"));
  for (const [name, model] of goldenModels()) {
    const path = join(import.meta.dir, "__golden__", `${name}.json`);
    const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
    expect(JSON.stringify([...renderGeneration(model)], null, 2) + "\n").toBe(files.readText(path));
    expect(renderGeneration(model).get("http/00-default.conf")?.startsWith(log)).toBe(true);
  }
});

test("the admin host enforces bouncer decisions without AppSec when CrowdSec is enabled", () => {
  const model = securityModels().get("admin-hardened")!;
  model.crowdsec = { enabled: true, apiKey: "0123456789abcdefghijklmnopqrstuv" };
  const admin = renderGeneration(model).get("http/00-admin.conf") ?? "";
  expect(admin).toContain("    set $crowdsec_disable_bouncer 0;\n    set $crowdsec_disable_appsec 1;\n    access_by_lua_block { if cs then ngx.ctx.npc_stopped = true; ngx.var.npc_stopped = '1'; cs.Allow(ngx.var.remote_addr); ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end }\n");
  expect(admin.indexOf("access_by_lua_block")).toBeGreaterThan(admin.indexOf("server_name"));
  expect(renderGeneration(securityModels().get("admin-hardened")!).get("http/00-admin.conf")).not.toContain("crowdsec");
});

test("the admin host uses the relaxed rate-limit preset so the UI's own cold-load burst is never answered with 429", () => {
  const rendered = renderGeneration(securityModels().get("admin-hardened")!);
  expect(rendered.get("http/01-security.conf")).toContain("zone=npc_req_admin:10m rate=30r/s;");
  expect(rendered.get("http/00-admin.conf")).toContain("limit_req zone=npc_req_admin burst=60 nodelay;\n    limit_conn npc_conn_admin 50;\n");
});
