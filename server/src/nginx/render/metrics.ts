export const METRICS_SOCKET = "/run/npc/nginx-metrics.sock";

export function metricsHttp(): string {
  return `lua_shared_dict npc_metrics 8m;
lua_shared_dict npc_live 1m;
log_by_lua_block {
    -- The socket's own reads (host id "-") and auth subrequests must not inflate traffic.
    -- Every server block sets $npc_host_id, so reading it never logs "uninitialized variable".
    local host = ngx.var.npc_host_id
    if host == nil or host == "-" or ngx.is_subrequest then return end
    pcall(function()
        local dict = ngx.shared.npc_metrics
        local function add(name, value)
            if value and value >= 0 then dict:incr(host .. ":" .. name, value, 0) end
        end
        add("requests", 1)
        local class = math.floor(ngx.status / 100)
        if class >= 1 and class <= 5 then add("s" .. class .. "xx", 1) end
        add("bytes", tonumber(ngx.var.bytes_sent) or 0)
        local elapsed = tonumber(ngx.var.request_time) or 0
        local bounds = {0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
        local bucket = 7
        for i, bound in ipairs(bounds) do
            if elapsed <= bound then bucket = i - 1; break end
        end
        add("b" .. bucket, 1)
        if ngx.ctx.npc_stopped then add("stopped", 1) end
    end)
    pcall(function()
        local dict = ngx.shared.npc_live
        local cc = ngx.var.npc_geo_country
        if type(cc) ~= "string" or not string.match(cc, "^[A-Z][A-Z]$") then cc = "ZZ" end
        dict:incr("c:" .. cc .. ":r", 1, 0)
        if ngx.ctx.npc_stopped then
            dict:incr("c:" .. cc .. ":s", 1, 0)
            local seq = dict:incr("seq", 1, 0)
            if seq then
                dict:set("e:" .. (seq % 256), require("cjson").encode({seq, ngx.now(),
                    ngx.var.remote_addr, cc, host, ngx.var.request_method,
                    string.sub(ngx.var.request_uri or "", 1, 512), ngx.status}))
            end
        end
    end)
}
server {
    listen unix:${METRICS_SOCKET};
    server_name _;
    set $npc_host_id "-";
    set $npc_host_kind default;
    set $npc_stopped 0;
    access_log off;
    location = /counters {
        default_type application/json;
        content_by_lua_block {
            local dict = ngx.shared.npc_metrics
            local counters = {}
            for _, key in ipairs(dict:get_keys(0)) do counters[key] = dict:get(key) end
            ngx.say(require("cjson").encode(counters))
        }
    }
    location = /live {
        default_type application/json;
        content_by_lua_block {
            local dict = ngx.shared.npc_live
            local cjson = require("cjson")
            local seq = dict:get("seq") or 0
            local arg = ngx.req.get_uri_args().after
            local after = type(arg) == "string" and string.match(arg, "^[0-9]+$") and tonumber(arg) or nil
            if not after or after > seq then after = 0 end
            after = math.max(after, seq - 256)
            local countries = {}
            for _, key in ipairs(dict:get_keys(0)) do
                local cc = string.match(key, "^c:([A-Z][A-Z]):[rs]$")
                if cc then countries[cc] = {dict:get("c:" .. cc .. ":r") or 0, dict:get("c:" .. cc .. ":s") or 0} end
            end
            local events = {}
            for id = after + 1, seq do
                local raw = dict:get("e:" .. (id % 256))
                if raw then
                    local ok, event = pcall(cjson.decode, raw)
                    if ok and type(event) == "table" and event[1] == id then events[#events + 1] = event end
                end
            end
            -- Lua cjson encodes an empty table as {}, not []; construct the array explicitly.
            local encoded = {}
            for i, event in ipairs(events) do encoded[i] = cjson.encode(event) end
            ngx.say('{"seq":' .. seq .. ',"countries":' .. cjson.encode(countries) .. ',"events":[' .. table.concat(encoded, ",") .. ']}')
        }
    }
    location / { return 404; }
}
`;
}
