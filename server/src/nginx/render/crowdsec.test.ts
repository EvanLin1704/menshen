import { expect, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../../adapters/fs";
import { renderGeneration } from ".";
import { metricsHttp } from "./metrics";
import { crowdsecModels } from "./crowdsec.fixtures";

for (const [name, model] of crowdsecModels()) {
  test(`bouncer golden and phase order: ${name}`, () => {
    const files = renderGeneration(model);
    const golden = join(import.meta.dir, "__golden__", `crowdsec-${name}.json`);
    const fs = createFileSystem({ writable: [], readOnlyFiles: [golden] });
    expect(JSON.stringify([...files], null, 2) + "\n").toBe(fs.readText(golden));
    const path = name.startsWith("default-") ? "http/00-default.conf" : [...files.keys()].find((path) => /http\/(?:proxy|redirect|dead)-/.test(path))!;
    const content = files.get(path)!.replace(metricsHttp(), "");
    for (const server of content.slice(content.indexOf("server {\n")).trim().split("\n\nserver {")) {
      expect(server).toContain("access_by_lua_block { if cs then ngx.ctx.npc_stopped = true; ngx.var.npc_stopped = '1'; cs.Allow(ngx.var.remote_addr); ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end }");
      expect(server).toContain("set $crowdsec_disable_bouncer 0;");
      expect(server).not.toMatch(/\breturn \d/);
      const terminal = server.indexOf("content_by_lua_block");
      if (terminal >= 0) {
        expect(server.indexOf("access_by_lua_block")).toBeLessThan(terminal);
        expect(server.slice(terminal)).toMatch(/return ngx\.(redirect|exit)\(/);
      } else if (name === "default-close_444") {
        expect(server).toContain("ssl_reject_handshake on;");
      } else if (name === "default-landing") {
        expect(server).toContain("try_files $uri $uri/ =404;");
      } else {
        expect(path).toContain("proxy-");
        expect(server).toContain("proxy_pass ");
      }
    }
    const acme = content.match(/location \^~ \/\.well-known\/acme-challenge\/ \{([^}]+)\}/)?.[1];
    expect(acme).toContain("set $crowdsec_disable_bouncer 1;");
    expect(acme).toContain("root /data/acme/webroot;");
    expect(acme).not.toContain("content_by_lua");
    expect(acme).not.toContain("cs.Allow");
  });
}

test("WAF off still enforces LAPI decisions; disabling CrowdSec preserves rewrite responses", () => {
  for (const model of crowdsecModels().values()) {
    for (const host of [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts]) host.wafMode = "off";
    const hosts = (enabled: boolean) => [...renderGeneration({ ...model, crowdsec: { ...model.crowdsec, enabled } })]
      .filter(([path]) => /http\/(?:proxy|redirect|dead)-/.test(path) || path === "http/00-default.conf").map(([, value]) => value.replace(metricsHttp(), "")).join("");
    expect(hosts(true)).toContain("set $crowdsec_disable_appsec 1;");
    expect(hosts(true)).toContain("cs.Allow(ngx.var.remote_addr)");
    expect(hosts(false)).not.toContain("_by_lua_block");
    if (hosts(true).includes("content_by_lua_block")) expect(hosts(false)).toMatch(/return (301|404|444)/);
  }
});

test("redirect responses preserve every supported code, scheme, IPv6 address and path option", () => {
  for (const code of [300, 301, 302, 303, 307, 308] as const) for (const scheme of ["auto", "http", "https"] as const) for (const preservePath of [false, true]) {
    const model = crowdsecModels().get("redirect-http")!;
    Object.assign(model.redirectionHosts[0]!, { forwardHttpCode: code, forwardScheme: scheme, preservePath });
    const rendered = renderGeneration(model).get("http/redirect-1.conf")!;
    const expression = `${scheme === "auto" ? "ngx.var.scheme" : `"${scheme}"`} .. "://[::1]"${preservePath ? " .. ngx.var.request_uri" : ""}`;
    if (code === 300) {
      expect(rendered).toContain(`ngx.print(${expression})`);
      expect(rendered).toContain("ngx.status = 300");
      expect(rendered).toContain('ngx.header.content_type = "text/plain"');
      expect(rendered).not.toContain("ngx.redirect");
    } else expect(rendered).toContain(`return ngx.redirect(${expression}, ${code})`);
  }
  for (const publicHttpsPort of [443, 18443]) {
    const model = crowdsecModels().get("proxy-captcha")!; model.publicHttpsPort = publicHttpsPort;
    const rendered = renderGeneration(model).get("http/proxy-1.conf")!;
    expect(rendered).toContain(`return ngx.redirect("https://" .. ngx.var.host .. "${publicHttpsPort === 443 ? "" : ":18443"}" .. ngx.var.request_uri, 301)`);
    expect(rendered).not.toContain("ngx.exit(403)");
  }
});

test("redirect Lua only interpolates validated target literals", () => {
  for (const forwardDomainName of ['test" .. os.execute("bad")', "test;return", "$host", "test\n", "test\\x", "test}#", "test'", "test:443"]) {
    const model = crowdsecModels().get("redirect-http")!;
    model.redirectionHosts[0]!.forwardDomainName = forwardDomainName;
    expect(() => renderGeneration(model)).toThrow();
  }
});
