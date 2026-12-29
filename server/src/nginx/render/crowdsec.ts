import { z } from "@npc/shared";
import { APP_VERSION } from "../../version";
import type { HttpHost, RenderModel } from ".";
import { BouncerKey, CrowdsecRenderContextSchema } from "../../crowdsec/context";

export function httpLevel(context: RenderModel["crowdsec"]): string {
  if (!context.enabled) return "";
  return `lua_shared_dict crowdsec_cache 50m;
init_by_lua_block {
    local loaded, library = pcall(require, "crowdsec")
    cs = nil
    if loaded then
        local ok, initialized = pcall(library.init, "/data/nginx/current/crowdsec/bouncer.conf", "menshen/${APP_VERSION}")
        if ok and initialized then
            -- Allow exits the Lua handler with DECLINED even for allowed requests.
            -- Give only that function a private ngx facade: no global ngx mutation,
            -- no per-request swaps across yielding AppSec/captcha calls.
            local allow_env = getfenv(library.Allow)
            local allow_ngx = setmetatable({ exit = function(status)
                if status == ngx.DECLINED then ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end
                return ngx.exit(status)
            end }, { __index = ngx })
            setfenv(library.Allow, setmetatable({ ngx = allow_ngx }, { __index = allow_env }))
            cs = library
        end
    end
    if not cs then ngx.log(ngx.WARN, "CrowdSec bouncer initialization unavailable") end
}
init_worker_by_lua_block {
    if cs then
        if cs.get_mode() == "stream" and ngx.worker.id() == 0 then cs.SetupStream() end
        cs.SetupMetrics()
    end
}
map "$npc_stopped:$status" $npc_crowdsec_status { default $status; "~^1:" 444; }
log_format npc_crowdsec '$remote_addr - $remote_user [$time_local] "$request" $npc_crowdsec_status $body_bytes_sent "$http_referer" "$http_user_agent"';
access_log /data/logs/nginx-access.log npc_crowdsec buffer=32k flush=5s;
`;
}
export function serverLevel(host: HttpHost | "default" | "acme" | "admin", context: RenderModel["crowdsec"]): string {
  if (!context.enabled) return "";
  if (host === "acme") return "set $crowdsec_disable_bouncer 1;\n";
  if (host === "default" || host === "admin") return "set $crowdsec_disable_bouncer 0;\nset $crowdsec_disable_appsec 1;\naccess_by_lua_block { if cs then ngx.ctx.npc_stopped = true; ngx.var.npc_stopped = '1'; cs.Allow(ngx.var.remote_addr); ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end }\n";
  return `set $crowdsec_disable_bouncer 0;
set $crowdsec_disable_appsec ${host.wafMode === "off" ? "1" : "0"};
access_by_lua_block { if cs then ngx.ctx.npc_stopped = true; ngx.var.npc_stopped = '1'; cs.Allow(ngx.var.remote_addr); ngx.ctx.npc_stopped = nil; ngx.var.npc_stopped = '0' end }
`;
}
export function bouncerConfig(input: RenderModel["crowdsec"]): string | null {
  if (!input.enabled) return null;
  try {
    const context = CrowdsecRenderContextSchema.parse(input);
    const key = BouncerKey.parse(context.apiKey);
    const fields = ["ENABLED=true", "API_URL=http://127.0.0.1:8085", `API_KEY=${key}`, "MODE=stream",
      "UPDATE_FREQUENCY=10", "BOUNCING_ON_TYPE=all", "FALLBACK_REMEDIATION=ban", "APPSEC_URL=http://127.0.0.1:7422",
      `APPSEC_FAILURE_ACTION=${context.settings?.appsecFailureAction ?? "passthrough"}`, "APPSEC_PROCESS_TIMEOUT=1000",
      "BAN_TEMPLATE_PATH=/usr/share/npc/crowdsec/templates/ban.html", "RET_CODE=403",
      "CAPTCHA_TEMPLATE_PATH=/usr/share/npc/crowdsec/templates/captcha.html", "EXCLUDE_LOCATION=/.well-known/acme-challenge"];
    if (context.settings?.captcha && context.captchaSecret) {
      const value = z.string().min(1).max(4096).refine((entry) => !/[\s\p{C}]/u.test(entry));
      fields.push("CAPTCHA_PROVIDER=turnstile", `SITE_KEY=${value.parse(context.settings.captcha.siteKey)}`,
        `SECRET_KEY=${value.parse(context.captchaSecret)}`);
    }
    return fields.join("\n") + "\n";
  } catch { throw new Error("Invalid private CrowdSec render context"); }
}
