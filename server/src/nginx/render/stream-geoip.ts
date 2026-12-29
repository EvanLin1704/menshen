import { CountryCodes, IdSchema, Port } from "@npc/shared";
import type { StreamRecord } from "@npc/shared";
import type { UpstreamResolution } from "../model";
import { upstreamAddress } from "./upstream";

export const STREAM_REJECT_SOCKET = "/run/npc/stream-reject.sock";
export const STREAM_REJECT_UDP_SOCKET = "/run/npc/stream-reject-udp.sock";

export function streamGeoip(): string {
  return `geoip2 /data/geoip/dbip-country-lite.mmdb {
    auto_reload 1h;
    $npc_stream_country country iso_code;
}
server {
    listen unix:${STREAM_REJECT_SOCKET};
    access_log off;
    return "";
}
server {
    listen unix:${STREAM_REJECT_UDP_SOCKET} udp;
    access_log off;
    return "";
}
`;
}

export function streamRouting(value: StreamRecord, facts: UpstreamResolution, udp: boolean, countryRules: boolean) {
  const target = upstreamAddress(value.forwardingHost, facts, "stream", value.id);
  const real = `"${target.address}:${Port.parse(value.forwardingPort)}"`;
  if (!countryRules || value.geoMode === "off") return { map: "", setup: target.setup, destination: real };
  const suffix = `${IdSchema.parse(value.id)}_${udp ? "udp" : "tcp"}`;
  const variable = `$npc_stream_target_${suffix}`;
  const reject = `"unix:${udp ? STREAM_REJECT_UDP_SOCKET : STREAM_REJECT_SOCKET}"`;
  const allow = value.geoMode === "allow";
  const countries = CountryCodes.parse(value.geoCountries).sort();
  const group = target.setup ? "" : `upstream npc_stream_${suffix} {\n    server ${target.address}:${Port.parse(value.forwardingPort)};\n}\n`;
  const pass = group ? `npc_stream_${suffix}` : real;
  const map = group + `map $npc_stream_country ${variable} {\n    default ${allow ? reject : pass};\n    "" ${pass};\n` +
    countries.map((country) => `    ${country} ${allow ? pass : reject};\n`).join("") + "}\n";
  return { map, setup: target.setup, destination: variable };
}
