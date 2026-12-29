import { expect, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../../adapters/fs";
import { openDatabase } from "../../adapters/sqlite";
import { createLogger } from "../../adapters/logger";
import { createTestLayout } from "../../testing/fixtures";
import { managedRoots } from "../../paths";
import { migrateCore } from "../../main";
import { createConfigEngine } from "../engine";
import { createHostModelRepository, readUpstreamResolution } from "../model";
import { renderGeneration } from ".";
import { upstreamModel, upstreamModels } from "./upstream.fixtures";

const passes = (content: string) => [...content.matchAll(/\bproxy_pass ([^;]+);/g)].map((match) => match[1]!);

for (const [name, model] of upstreamModels()) test(`upstream golden: ${name}`, () => {
  const path = join(import.meta.dir, "__golden__", `upstream-${name}.json`);
  const files = createFileSystem({ writable: [], readOnlyFiles: [path] });
  expect(JSON.stringify([...renderGeneration(model)], null, 2) + "\n").toBe(files.readText(path));
  expect([...renderGeneration(structuredClone(model))]).toEqual([...renderGeneration(model)]);
});

for (const address of ["192.0.2.10", "2001:db8::10", "::ffff:192.0.2.10", "localhost", "host.docker.internal", "does-not-exist.invalid"]) {
  test(`all upstream kinds preserve authority, URI, Host and SNI for ${address}`, () => {
    const output = renderGeneration(upstreamModel(address));
    const http = output.get("http/proxy-7.conf")!;
    const stream = output.get("stream/stream-7.conf")!;
    const dynamic = address === "does-not-exist.invalid";
    const authority = address.includes(":") ? `[${address}]` : address;
    const target = (kind: string) => dynamic ? `$npc_upstream_${kind}_7${kind === "location" ? "_9" : ""}` : authority;
    const auth = `"https://${target("auth")}:8444/verify?next=a%2Fb&x=1"`;
    expect(passes(http).filter((pass) => pass === auth)).toHaveLength(2);
    for (const [kind, port] of [["proxy", 9443], ["location", 9444]] as const) {
      expect(passes(http).filter((pass) => pass === `"https://${target(kind)}:${port}"`)).toHaveLength(4);
      if (dynamic) expect(http).toContain(`set ${target(kind)} "${address}";`);
    }
    expect(passes(stream)).toEqual([`"${target("stream")}:19002"`, `"${target("stream")}:19002"`]);
    expect(stream).toContain("listen 19001;");
    expect(stream).toContain("listen 19001 udp;");
    expect(http).toContain("proxy_set_header Host $host;");
    expect(http).toContain("proxy_set_header Host $proxy_host;");
    expect(http).toContain(`proxy_ssl_name "${address}";`);
    expect(http).toContain("proxy_ssl_server_name on;");
    expect(http).toContain("proxy_ssl_verify on;");
    expect(http).toContain("proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;");
    if (dynamic) {
      expect(http).toContain(`set ${target("auth")} "${address}";`);
      expect(stream).toContain(`set ${target("stream")} "${address}";`);
      expect(passes(http + stream).every((pass) => !pass.includes(address))).toBe(true);
    } else expect(http + stream).not.toContain("$npc_upstream_");
  });
}

test("missing/empty nameservers fall back in HTTP and stream; IPv6 resolvers are bracketed", () => {
  const model = upstreamModel();
  const configured = "resolver 10.0.0.53 [2001:db8::53] valid=30s;\nresolver_timeout 5s;\n";
  expect(renderGeneration(model).get("http/00-default.conf")).toContain(configured);
  expect(renderGeneration(model).get("stream/00-resolver.conf")).toBe(configured);
  for (const empty of [false, true]) {
    if (empty) model.nameservers = []; else delete model.nameservers;
    const output = renderGeneration(model);
    const fallback = "resolver 127.0.0.11 valid=30s;\nresolver_timeout 5s;\n";
    expect(output.get("http/00-default.conf")).toContain(fallback);
    expect(output.get("stream/00-resolver.conf")).toBe(fallback);
  }
});

test("hosts-file knowledge is explicit and variable names depend only on IDs", () => {
  const model = upstreamModel("host.docker.internal");
  delete model.hosts;
  const first = renderGeneration(model);
  model.proxyHosts[0]!.forwardHost = "other-container";
  const second = renderGeneration(model);
  expect(passes(first.get("http/proxy-7.conf")!)).toEqual(passes(second.get("http/proxy-7.conf")!));
  expect(passes(first.get("stream/stream-7.conf")!)).toEqual(["\"$npc_upstream_stream_7:19002\"", "\"$npc_upstream_stream_7:19002\""]);
  expect([...first.values()].join("")).not.toMatch(/\$npc_upstream_[^\s";:]*host/);
  model.proxyHosts[0]!.locations = [{ ...model.proxyHosts[0]!.locations[0]!, path: "/" }];
  const replaced = renderGeneration(model).get("http/proxy-7.conf")!;
  expect(replaced).not.toContain("$npc_upstream_proxy_7");
  expect(replaced).toContain("$npc_upstream_location_7_9");
});

test("unknown names never occur literally in any proxy_pass argument", () => {
  const model = upstreamModel();
  model.proxyHosts[0]!.forwardAuthUrl = "http://auth-does-not-exist.invalid/verify";
  model.proxyHosts[0]!.locations[0]!.forwardHost = "location-does-not-exist.invalid";
  model.streams[0]!.forwardingHost = "stream-does-not-exist.invalid";
  const all = [...renderGeneration(model).values()].join("\n");
  expect(passes(all)).toHaveLength(12);
  for (const pass of passes(all)) expect(pass).toContain("$npc_upstream_");
  expect(passes(all).join("")).not.toContain(".invalid");
});

test("renderer revalidates every supplied system fact", () => {
  for (const bad of ["dns.test", "8.8.8.8:53", "[::1]", "::1%lo", "1.1.1.1;return", "$host", "127.0.0.1\n", "192.0.2.0/24"]) {
    expect(() => renderGeneration({ ...upstreamModel(), nameservers: [bad] })).toThrow();
  }
  for (const bad of ["host;return", "$host", "*.test", "UPPERCASE", "host\n", "::1"]) {
    expect(() => renderGeneration({ ...upstreamModel(), hosts: [bad] })).toThrow();
  }
});

test("system facts accept only literal nameservers and aliases on valid hosts-file lines", () => {
  const contents = new Map([
    ["/etc/resolv.conf", `# nameserver 203.0.113.1
search example.test
nameserver 10.0.0.53 # local
nameserver 2001:db8::53 ; IPv6
nameserver ::ffff:192.0.2.53
nameserver 10.0.0.53
nameserver dns.test
nameserver 1.1.1.1:53
nameserver [::1]
nameserver ::1%lo
nameserver 8.8.8.8 extra
nameserver $host
nameserver 9.9.9.9;return 200;
`],
    ["/etc/hosts", `127.0.0.1 localhost LOCALHOST local-alias # ignored.test
::1 localhost ip6-localhost
172.20.0.1 host.docker.internal
192.0.2.10 valid.test bad_name *.wild.test $host bad;return
bad-address rejected.test
192.0.2.1;inject nope.test
`],
  ]);
  const facts = readUpstreamResolution({ exists: (path) => contents.has(path), readText: (path) => contents.get(path)! });
  expect(facts.nameservers).toEqual(["10.0.0.53", "2001:db8::53", "::ffff:192.0.2.53", "9.9.9.9"]);
  expect(facts.hosts).toEqual(["host.docker.internal", "ip6-localhost", "local-alias", "localhost", "valid.test"]);
});

test("missing, unusable or confined system files use safe defaults", () => {
  const fallback = { nameservers: ["127.0.0.11"], hosts: [] };
  expect(readUpstreamResolution({ exists: () => false, readText: () => { throw new Error("Must not read"); } })).toEqual(fallback);
  expect(readUpstreamResolution({ exists: () => true, readText: () => "nameserver invalid\nnot-an-ip invalid.test" })).toEqual(fallback);
  expect(readUpstreamResolution({ exists: () => { throw new Error("Filesystem symlink rejected"); }, readText: () => "" })).toEqual(fallback);
  expect(readUpstreamResolution({ exists: () => true, readText: () => { throw new Error("Permission denied"); } })).toEqual(fallback);
  const layout = createTestLayout();
  try {
    const policy = managedRoots(layout.config);
    for (const path of ["/etc/resolv.conf", "/etc/hosts"]) {
      expect(policy.readOnlyFiles).toContain(path);
      expect(() => layout.files.resolve(path, "write")).toThrow("outside managed roots");
    }
  } finally { layout.cleanup(); }
});

test("engine refreshes injected system facts for preview, startup and apply without network or sockets", async () => {
  const layout = createTestLayout();
  const db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files);
  migrateCore(db);
  const model = upstreamModel();
  const systemFiles = new Map([["/etc/resolv.conf", "nameserver 192.0.2.53\n"], ["/etc/hosts", "127.0.0.1 localhost\n"]]);
  const reads: string[] = [];
  const files = { ...layout.files,
    exists: (path: string, kind?: "file" | "directory") => systemFiles.has(path) || layout.files.exists(path, kind),
    readText: (path: string) => {
      if (systemFiles.has(path)) { reads.push(path); return systemFiles.get(path)!; }
      return layout.files.readText(path);
    },
  };
  let worker = 1;
  let checks = 0;
  const engine = createConfigEngine({ db, paths: layout.config, files,
    repository: { ...createHostModelRepository(db), load: () => structuredClone(model) },
    logger: createLogger("upstream-test", () => {}), verificationMs: 0,
    supervisor: { status: () => ({ running: true, pid: 1, restarts: 0, lastExitCode: null, since: null }), reload: () => { worker++; return Promise.resolve(true); } },
    observation: { prepare() {}, errorLog: () => Buffer.alloc(0), workers: () => [worker] },
    processes: { run: () => {
      checks++;
      return Promise.resolve({ exitCode: 0, durationMs: 0, stdout: "configuration test is successful (injected)", stderr: "", stdoutTruncated: false, stderrTruncated: false });
    } },
  });
  try {
    const preview = await engine.renderPreview();
    expect(preview.get("http/00-default.conf")).toContain("resolver 192.0.2.53 valid=30s;");
    expect(passes(preview.get("http/proxy-7.conf")!).every((pass) => pass.includes("$npc_upstream_"))).toBe(true);
    await engine.ensureInitialGeneration();
    expect(engine.status().currentGeneration).toBe(1);
    systemFiles.set("/etc/resolv.conf", "nameserver 2001:db8::53\n");
    systemFiles.set("/etc/hosts", "192.0.2.10 does-not-exist.invalid\n");
    expect((await engine.renderPreview()).get("stream/00-resolver.conf")).toContain("resolver [2001:db8::53] valid=30s;");
    const result = await engine.apply("system facts changed", { kind: "system", role: "admin", label: "test" });
    expect(result.status).toBe("applied");
    expect(checks).toBe(2);
    expect(passes(engine.generationFiles(result.generationId!)!.get("http/proxy-7.conf")!).every((pass) => pass.includes("does-not-exist.invalid"))).toBe(true);
    expect(reads).toHaveLength(8);
  } finally { engine.close(); db.close(); layout.cleanup(); }
});
