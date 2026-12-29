import { expect, test } from "bun:test";
import { renderGeneration } from ".";
import { goldenModels } from "../fixtures";
import { crowdsecModels } from "./crowdsec.fixtures";
import { securityModels } from "./security.fixtures";
import { metricsHttp } from "./metrics";

test("every rendered HTTP server has a host identity; socket is isolated and counters are safe", () => {
  for (const model of [...goldenModels().values(), ...crowdsecModels().values(), ...securityModels().values()]) {
    const files = renderGeneration(model), metrics = files.get("http/00-default.conf")!;
    const all = [...files.values()].join("\n");
    expect(all.match(/log_by_lua_block/g)).toHaveLength(1);
    expect(all.match(/listen unix:/g)).toHaveLength(1);
    expect(metrics).toContain("lua_shared_dict npc_metrics 8m;");
    expect(metrics).toContain("listen unix:/run/npc/nginx-metrics.sock;");
    expect(metrics.slice(metrics.indexOf("listen unix:"), metrics.indexOf("map $http_upgrade"))).not.toMatch(/listen (?:[0-9]|localhost)/);
    expect(metrics).toContain("location = /counters"); expect(metrics).toContain("location / { return 404; }");
    expect(metrics).toContain('if host == nil or host == "-" or ngx.is_subrequest then return end');
    expect(metrics).toContain("pcall(function()"); expect(metrics).toContain('dict:incr(host .. ":" .. name, value, 0)');
    expect(metrics).toContain("{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}");
    expect(metrics).toContain('tonumber(ngx.var.bytes_sent)'); expect(metrics).toContain('if ngx.ctx.npc_stopped then add("stopped", 1) end');
    for (const [path, text] of files) {
      if (!path.startsWith("http/")) continue;
      expect(text.match(/\bserver \{/g)?.length ?? 0).toBe(text.match(/set \$npc_host_id /g)?.length ?? 0);
    }
    for (const [kind, hosts, file] of [["proxy", model.proxyHosts, "proxy"], ["redirection", model.redirectionHosts, "redirect"], ["dead", model.deadHosts, "dead"]] as const) {
      for (const host of hosts.filter(host => host.enabled)) expect(files.get(`http/${file}-${host.id}.conf`)).toContain(`set $npc_host_id "${kind}:${host.id}";`);
    }
  }
});

test("live Lua occurs once in its own dict and leaves the metrics producer and reader unchanged", () => {
  const text = metricsHttp();
  expect(text.match(/lua_shared_dict npc_live 1m;/g)).toHaveLength(1);
  expect(text.match(/location = \/live \{/g)).toHaveLength(1);
  const producer = text.slice(text.indexOf("    pcall(function()"), text.indexOf("    pcall(function()", text.indexOf("    pcall(function()") + 1));
  expect(producer).not.toContain("npc_live");
  expect(producer).not.toContain('"c:"'); expect(producer).not.toContain('"seq"');
  expect(producer).toContain("local dict = ngx.shared.npc_metrics");
  const live = text.slice(text.indexOf("    pcall(function()") + producer.length, text.indexOf("server {"));
  expect(live).not.toContain("npc_metrics");
  expect(live).toContain("local dict = ngx.shared.npc_live");
  expect(live).toContain('dict:incr("c:" .. cc .. ":r", 1, 0)');
  expect(live).toContain('dict:incr("c:" .. cc .. ":s", 1, 0)');
  expect(live).toContain("if ngx.ctx.npc_stopped then");
  expect(live).toContain("seq % 256"); expect(live).toContain('string.sub(ngx.var.request_uri or "", 1, 512)');
  expect(text.slice(text.indexOf("location = /counters"), text.indexOf("    location = /live"))).toBe(`location = /counters {
        default_type application/json;
        content_by_lua_block {
            local dict = ngx.shared.npc_metrics
            local counters = {}
            for _, key in ipairs(dict:get_keys(0)) do counters[key] = dict:get(key) end
            ngx.say(require("cjson").encode(counters))
        }
    }
`);
});

test("bouncer marks before calls, clears normal returns and DECLINED without globally replacing ngx", () => {
  const all = [...renderGeneration(crowdsecModels().get("proxy-captcha")!).values()].join("\n");
  expect(all).toContain("ngx.ctx.npc_stopped = true; ngx.var.npc_stopped = '1'; cs.Allow(ngx.var.remote_addr); ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0'");
  expect(all).toContain("if status == ngx.DECLINED then ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end");
  expect(all).toContain("setfenv(library.Allow, setmetatable({ ngx = allow_ngx }, { __index = allow_env }))");
  expect(all).not.toContain("ngx.exit =");
});
