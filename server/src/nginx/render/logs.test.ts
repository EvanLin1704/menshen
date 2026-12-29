import { expect, test } from "bun:test";
import { LOGS_DEFAULTS } from "@npc/shared";
import { renderGeneration } from ".";
import { goldenModels, proxyModel } from "../fixtures";
import { securityModels } from "./security.fixtures";

test("HTTP logging enabled/disabled, privacy, every server kind and metrics exclusion", () => {
  for (const model of [...goldenModels().values(), ...securityModels().values()]) {
    const files = renderGeneration(model), http = [...files].filter(([path]) => path.startsWith("http/")).map(([, text]) => text).join("\n");
    expect(http).toContain("log_format npc_access escape=json"); expect(http).toContain("access_log /data/logs/access/http.log npc_access buffer=64k flush=5s;");
    expect(http.match(/server \{/g)).toHaveLength(http.match(/set \$npc_host_kind /g)!.length);
    expect(http.match(/server \{/g)).toHaveLength(http.match(/set \$npc_stopped 0;/g)!.length);
    expect(http).toContain('set $npc_host_id "-";\n    set $npc_host_kind default;\n    set $npc_stopped 0;\n    access_log off;');
    model.settings.logs = { ...LOGS_DEFAULTS, enabled: false };
    expect([...renderGeneration(model).values()].join("\n")).not.toContain("npc_access");
    expect(renderGeneration(model).get("http/00-default.conf")).toContain("access_log /dev/$npc_stdout npc_json;");
  }
  const privacy = proxyModel(); privacy.settings.security.privacyLogging = true;
  const output = [...renderGeneration(privacy).values()].join("\n"); expect(output.match(/"clientIp":"\$npc_log_addr"/g)).toHaveLength(1);
  expect(output).toContain('"remote_addr":"$npc_log_addr"');
});
test("stream logging has IDs, privacy map and optional GeoIP without requiring country rules", () => {
  const model = goldenModels().get("stream-both")!;
  const output = renderGeneration(model);
  expect(output.get("stream/00-access.conf")).toContain('"country":""');
  expect(output.get("stream/00-access.conf")).not.toContain("geoip2");
  expect(output.get("stream/stream-1.conf")?.match(/set \$npc_stream_id 1;/g)).toHaveLength(2);
  expect(output.get("stream/00-access.conf")).toContain("access_log /data/logs/access/stream.log npc_stream buffer=16k flush=5s;");
  model.settings.security.privacyLogging = true;
  expect(renderGeneration(model).get("stream/00-access.conf")).toContain("map $remote_addr $npc_log_addr");
  expect(renderGeneration({ ...model, geoipAvailable: true }).get("stream/00-access.conf")).toContain("$npc_geo_country country iso_code;");
  model.settings.logs = { ...LOGS_DEFAULTS, enabled: false }; expect(renderGeneration(model).has("stream/00-access.conf")).toBe(false);
  model.streams = []; expect([...renderGeneration(model).keys()].some((path) => path.startsWith("stream/"))).toBe(false);
});
