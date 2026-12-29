import { expect, spyOn, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../../adapters/fs";
import { renderGeneration } from ".";
import { goldenModels, proxyModel } from "../fixtures";
import * as security from "./security";
import * as crowdsec from "./crowdsec";
import { securityModels } from "./security.fixtures";
import { crowdsecModels } from "./crowdsec.fixtures";
import { upstreamModels } from "./upstream.fixtures";

for (const [name, model] of goldenModels()) {
  test(`golden: ${name}`, () => {
    const path = join(import.meta.dir, "__golden__", `${name}.json`);
    const fs = createFileSystem({ writable: [], readOnlyFiles: [path] });
    expect(JSON.stringify([...renderGeneration(model)], null, 2) + "\n").toBe(fs.readText(path));
    expect([...renderGeneration(structuredClone(model))]).toEqual([...renderGeneration(model)]);
  });
}

test("generated files use the container ports without obsolete listeners or admin upstreams", () => {
  for (const model of [...goldenModels().values(), ...securityModels().values(), ...crowdsecModels().values(), ...upstreamModels().values()]) {
    for (const content of renderGeneration(model).values()) {
      expect(content).not.toMatch(/listen (?:8080|8443)\b|127\.0\.0\.1:8081\b/);
    }
  }
});

test("renderer rejects tampered rows instead of escaping nginx syntax", () => {
  const invalid = ["good.test;return 200", "foo\nbar", "example.test#", "$host", "x\";}", "foo\\bar", "*.example.test"];
  for (const forwardHost of invalid) {
    const model = proxyModel();
    const host = model.proxyHosts[0];
    if (!host) throw new Error("Missing fixture");
    host.forwardHost = forwardHost;
    expect(() => renderGeneration(model)).toThrow();
  }
  for (const redirectUrl of ["https://example.test/$uri", 'https://example.test/"x', "https://example.test/a;b"]) {
    expect(() => renderGeneration({ ...proxyModel(), defaultSite: { mode: "redirect", redirectUrl } })).toThrow();
  }
  const model = proxyModel();
  const host = model.proxyHosts[0];
  if (!host) throw new Error("Missing fixture");
  host.locations = [{ id: 1, proxyHostId: 1, position: 0, path: "/;return", forwardScheme: "http", forwardHost: "localhost", forwardPort: 80, advancedConfig: "" }];
  expect(() => renderGeneration(model)).toThrow();
  host.locations = []; host.advancedConfig = "bad\0directive";
  expect(() => renderGeneration(model)).toThrow();
});

test("disabled hosts are omitted, custom / does not duplicate the default location, QUIC options occur only in the default", () => {
  const model = proxyModel();
  const host = model.proxyHosts[0];
  if (!host) throw new Error("Missing fixture");
  host.enabled = false;
  expect(renderGeneration(model).has("http/proxy-1.conf")).toBe(false);
  host.enabled = true; host.http3 = true;
  host.locations = [{ id: 1, proxyHostId: 1, position: 0, path: "/", forwardScheme: "http", forwardHost: "localhost", forwardPort: 81, advancedConfig: "" }];
  const rendered = renderGeneration(model).get("http/proxy-1.conf") ?? "";
  expect(rendered.match(/location "\/"/g)?.length).toBe(2);
  expect(rendered).not.toContain("reuseport");
  expect(rendered).not.toContain("default_server");
  expect(rendered).toContain('h3=":18443"');
});


test("advanced text stays verbatim inside server and location fences", () => {
  const model = proxyModel();
  const host = model.proxyHosts[0];
  if (!host) throw new Error("Missing fixture");
  const snippet = '  # Preserve whitespace\nclient_max_body_size 3m;';
  host.advancedConfig = snippet;
  host.locations = [{ id: 1, proxyHostId: 1, position: 0, path: "/api", forwardScheme: "http", forwardHost: "localhost", forwardPort: 80, advancedConfig: snippet }];
  const output = renderGeneration(model).get("http/proxy-1.conf") ?? "";
  expect(output.split(snippet)).toHaveLength(3);
});

test("P2 hooks emit optional files, insert server snippets after names and suffix all TCP listens", () => {
  const spies = [
    spyOn(security, "httpLevel").mockReturnValue("# security http\n"),
    spyOn(security, "serverLevel").mockReturnValue("# security server\n"),
    spyOn(security, "listenOptions").mockReturnValue(" proxy_protocol"),
    spyOn(security, "adminHost").mockReturnValue("# admin host\n"),
    spyOn(crowdsec, "httpLevel").mockReturnValue("# crowdsec http\n"),
    spyOn(crowdsec, "serverLevel").mockReturnValue("# crowdsec server\n"),
    spyOn(crowdsec, "bouncerConfig").mockReturnValue("# bouncer config\n"),
  ];
  try {
    const model = goldenModels().get("proxy-full");
    if (!model) throw new Error("Missing fixture");
    const output = renderGeneration(model);
    expect(output.get("http/00-crowdsec.conf")).toBe("# crowdsec http\n");
    expect(output.get("http/01-security.conf")).toBe("# security http\n");
    expect(output.get("http/00-admin.conf")).toBe("# admin host\n");
    expect(output.get("crowdsec/bouncer.conf")).toBe("# bouncer config\n");
    expect(security.httpLevel).toHaveBeenCalledWith(expect.any(Object), model.settings.security, { geoipAvailable: false });
    expect(security.adminHost).toHaveBeenCalledWith(model.settings.security, model.certificates);
    expect(crowdsec.serverLevel).toHaveBeenCalledWith("default", model.crowdsec);
    expect(crowdsec.serverLevel).toHaveBeenCalledWith("acme", model.crowdsec);
    const host = output.get("http/proxy-1.conf") ?? "";
    expect(host.match(/server_name "acceptance.test";\n    set \$npc_host_id "proxy:1";\n    set \$npc_host_kind proxy;\n    set \$npc_stopped 0;\n    # crowdsec server\n    # security server\n/g)).toHaveLength(2);
    const all = [...output.values()].join("\n");
    expect(all.match(/listen 80[^;]*proxy_protocol;/g)).toHaveLength(2);
    expect(all.match(/listen 443 ssl[^;]*proxy_protocol;/g)).toHaveLength(2);
    expect(all.match(/listen 443 quic reuseport default_server;/g)).toHaveLength(1);
    expect(all).not.toContain("quic proxy_protocol");
  } finally { for (const spy of spies) spy.mockRestore(); }
  expect(renderGeneration(proxyModel()).has("http/00-crowdsec.conf")).toBe(false);
  expect(renderGeneration(proxyModel()).has("http/01-security.conf")).toBe(false);
});
