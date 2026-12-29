import { expect, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../../adapters/fs";
import { renderGeneration } from ".";
import { streamCountryModels, streamModels } from "./stream.fixtures";
import { STREAM_BANS_PATH } from "./stream-bans";
import { STREAM_REJECT_SOCKET, STREAM_REJECT_UDP_SOCKET } from "./stream-geoip";

for (const [name, model] of streamModels()) {
  test(`stream protection golden: ${name} (TCP and UDP)`, () => {
    const path = join(import.meta.dir, "__golden__", `stream-protection-${name}.json`);
    const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
    const rendered = [...renderGeneration(model)].filter(([path]) => path.startsWith("stream/"));
    expect(JSON.stringify(rendered, null, 2) + "\n").toBe(files.readText(path));
    const content = rendered.find(([path]) => path === "stream/stream-1.conf")![1];
    expect(content.match(/server \{/g)).toHaveLength(2);
    if (name === "both") expect(content.indexOf(`include ${STREAM_BANS_PATH};`)).toBeLessThan(content.indexOf("allow 203.0.113.0/24;"));
  });
}

test("stream renderer rejects invalid stored sources and respects each protocol and disabled state", () => {
  const model = streamModels().get("both")!, stream = model.streams[0]!;
  for (const source of ["all", "::1; deny all", "127.0.0.1\n", "$remote_addr"]) {
    stream.allowedSources = [source]; expect(() => renderGeneration(model)).toThrow();
  }
  stream.allowedSources = ["::1"];
  stream.udpForwarding = false;
  expect(renderGeneration(model).get("stream/stream-1.conf")).not.toContain(" udp;");
  stream.udpForwarding = true; stream.tcpForwarding = false;
  expect(renderGeneration(model).get("stream/stream-1.conf")?.match(/server \{/g)).toHaveLength(1);
  stream.enabled = false;
  expect([...renderGeneration(model).keys()].some((key) => key.startsWith("stream/"))).toBe(false);
});

for (const [name, model] of streamCountryModels()) {
  test(`stream country golden: ${name} (TCP and UDP)`, () => {
    const path = join(import.meta.dir, "__golden__", `stream-country-${name}.json`);
    const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
    const output = renderGeneration(model);
    const rendered = [...output].filter(([path]) => path.startsWith("stream/"));
    expect(JSON.stringify(rendered, null, 2) + "\n").toBe(files.readText(path));
    const active = name.startsWith("allow-") || name.startsWith("deny-");
    expect(output.has("stream/00-geoip.conf")).toBe(active);
    const stream = output.get("stream/stream-1.conf")!;
    for (const protocol of ["tcp", "udp"]) {
      const target = name.endsWith("hostname") ? "$npc_upstream_stream_1" : "192.0.2.10";
      if (active) {
        const reject = `unix:${protocol === "tcp" ? STREAM_REJECT_SOCKET : STREAM_REJECT_UDP_SOCKET}`;
        const allow = name.startsWith("allow-");
        expect(stream).toContain(`map $npc_stream_country $npc_stream_target_1_${protocol} {`);
        const pass = name.endsWith("hostname") ? `"${target}:22"` : `npc_stream_1_${protocol}`;
        if (!name.endsWith("hostname")) expect(stream).toContain(`upstream npc_stream_1_${protocol} {\n    server ${target}:22;\n}`);
        expect(stream).toContain(`default ${allow ? `"${reject}"` : pass};`);
        expect(stream).toContain(`"" ${pass};`);
        expect(stream).toContain(`TW ${allow ? pass : `"${reject}"`};`);
        expect(stream).toContain(`proxy_pass $npc_stream_target_1_${protocol};`);
      }
    }
    expect(stream.match(/include \/data\/nginx\/stream-bans.conf;/g)).toHaveLength(2);
    expect(stream.match(/allow 203.0.113.0\/24;/g)).toHaveLength(2);
    expect(stream.match(/deny all;/g)).toHaveLength(2);
  });
}

test("stream country rendering shares one GeoIP block and reject pair, with distinct maps per stream/protocol", () => {
  const model = streamCountryModels().get("allow-ip")!;
  model.streams.push({ ...model.streams[0]!, id: 2, incomingPort: 19023, geoMode: "deny", geoCountries: ["CN"] });
  const files = renderGeneration(model), all = [...files].filter(([path]) => path.startsWith("stream/")).map(([, content]) => content).join("\n");
  expect(all.match(/geoip2 \/data\/geoip\/dbip-country-lite.mmdb/g)).toHaveLength(1);
  expect(all.match(/listen unix:/g)).toHaveLength(2);
  for (const id of [1, 2]) for (const protocol of ["tcp", "udp"]) {
    expect(all.split(`map $npc_stream_country $npc_stream_target_${id}_${protocol} {`)).toHaveLength(2);
  }
  expect(files.get("http/01-security.conf")).toContain("$npc_geo_country");
  for (const stream of model.streams) stream.enabled = false;
  expect(renderGeneration(model).has("stream/00-geoip.conf")).toBe(false);
});

test("stream renderer rejects invalid stored country rules before emission", () => {
  const model = streamCountryModels().get("allow-hostname")!;
  for (const geoCountries of [[], ["tw"], ["TW", "TW"], ["TW; return 200"]]) {
    Reflect.set(model.streams[0]!, "geoCountries", geoCountries);
    expect(() => renderGeneration(model)).toThrow();
  }
});

test("country rules keep /etc/hosts aliases resolvable: a named upstream group, never a resolver variable", () => {
  const model = streamCountryModels().get("allow-hostname")!;
  const alias = model.streams[0]!.forwardingHost;
  const output = renderGeneration({ ...model, hosts: [...(model.hosts ?? []), alias] }).get("stream/stream-1.conf")!;
  for (const protocol of ["tcp", "udp"]) {
    expect(output).toContain(`upstream npc_stream_1_${protocol} {\n    server ${alias}:22;\n}`);
    expect(output).toContain(`TW npc_stream_1_${protocol};`);
  }
  expect(output).not.toContain("$npc_upstream_stream_1");
});
