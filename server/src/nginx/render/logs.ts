import type { RenderModel } from ".";

export function httpLogDefaults(kind: "proxy" | "redirection" | "dead" | "default" | "admin"): string {
  return `set $npc_host_kind ${kind};\nset $npc_stopped 0;\n`;
}
export function httpAccessLog(model: RenderModel): string {
  if (!model.settings.logs?.enabled) return "";
  const country = model.settings.security.geoip.enabled && model.geoipAvailable ? "$npc_geo_country" : "";
  const address = model.settings.security.privacyLogging ? "$npc_log_addr" : "$remote_addr";
  return `log_format npc_access escape=json
    '{"time":"$time_iso8601","clientIp":"${address}","country":"${country}",'
    '"hostId":"$npc_host_id","hostKind":"$npc_host_kind","host":"$host",'
    '"method":"$request_method","uri":"$request_uri","protocol":"$server_protocol",'
    '"status":"$status","bytesSent":"$bytes_sent","requestTime":"$request_time",'
    '"upstreamStatus":"$upstream_status","userAgent":"$http_user_agent","referer":"$http_referer",'
    '"tls":"$ssl_protocol","stopped":"$npc_stopped"}';
access_log /data/logs/access/http.log npc_access buffer=64k flush=5s;

`;
}
export function streamAccessLog(model: RenderModel): string {
  let text = "";
  const countryRules = model.settings.security.geoip.enabled && model.geoipAvailable && model.streams.some((entry) => entry.enabled && entry.geoMode !== "off");
  if (model.geoipAvailable) text += countryRules
    ? 'map $npc_stream_country $npc_geo_country { default $npc_stream_country; }\n'
    : 'geoip2 /data/geoip/dbip-country-lite.mmdb {\n    auto_reload 1h;\n    $npc_geo_country country iso_code;\n}\n';
  if (model.settings.security.privacyLogging) text += `map $remote_addr $npc_log_addr {
    default "::";
    "~^(?<npc_v4>[0-9]+\\.[0-9]+\\.[0-9]+)\\.[0-9]+$" $npc_v4.0;
    "~^(?<npc_v6>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}):" $npc_v6::;
    "~^(?<npc_v6_two>[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4})::" $npc_v6_two:0::;
    "~^(?<npc_v6_one>[0-9a-fA-F]{1,4})::" $npc_v6_one:0:0::;
}
`;
  return text + `log_format npc_stream escape=json
    '{"time":"$time_iso8601","clientIp":"${model.settings.security.privacyLogging ? "$npc_log_addr" : "$remote_addr"}",'
    '"country":"${model.geoipAvailable ? "$npc_geo_country" : ""}","streamId":"$npc_stream_id","listenPort":"$server_port",'
    '"protocol":"$protocol","status":"$status","bytesReceived":"$bytes_received","bytesSent":"$bytes_sent",'
    '"sessionTime":"$session_time","upstream":"$upstream_addr"}';
access_log /data/logs/access/stream.log npc_stream buffer=16k flush=5s;
`;
}
