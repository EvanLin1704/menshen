import { expect, test } from "bun:test";
import { dirname } from "node:path";
import type { FileSystem } from "../adapters/fs";
import { createLogger } from "../adapters/logger";
import { createSecretBox } from "../adapters/secrets";
import { openDatabase } from "../adapters/sqlite";
import { createTestLayout } from "../testing/fixtures";
import { migrateCore } from "../main";
import { emptyModel } from "../nginx/fixtures";
import { bootstrap, suricataLogPatterns } from "./bootstrap";
import { createCscli } from "./cscli";
import { seedFingerprint, syncSeed } from "./seed";

type Entry = { kind: "directory" } | { kind: "file"; bytes: Buffer } | { kind: "link"; target: string };
function memoryFiles() {
  const entries = new Map<string, Entry>([["/", { kind: "directory" }]]);
  const mutations: string[] = [];
  const error = (code: string) => Object.assign(new Error(code), { code });
  const entry = (path: string) => { const value = entries.get(path); if (!value) throw error("ENOENT"); return value; };
  const directory = (path: string) => { if (entry(path).kind !== "directory") throw error("ENOTDIR"); };
  const readFile = (path: string) => { const value = entry(path); if (value.kind !== "file") throw error("EINVAL"); return Buffer.from(value.bytes); };
  const writeFile = (path: string, bytes: Uint8Array, exclusive = false) => {
    directory(dirname(path)); if (exclusive && entries.has(path)) throw error("EEXIST");
    entries.set(path, { kind: "file", bytes: Buffer.from(bytes) }); mutations.push(path);
  };
  const mkdir = (path: string) => {
    if (entries.has(path)) { directory(path); return; }
    mkdir(dirname(path)); entries.set(path, { kind: "directory" }); mutations.push(path);
  };
  const files: FileSystem = {
    openReader() { throw new Error("Not used by seed sync"); },
    resolve: (path) => path, fileVersion: (path) => readFile(path).toString("hex"), readFile, readText: (path) => readFile(path).toString("utf8"), fileSize: (path) => readFile(path).length,
    writeFile, writeText: (path, value, exclusive) => writeFile(path, Buffer.from(value), exclusive), mkdir,
    exists(path, kind) {
      const value = entries.get(path); if (!value) return false;
      if (kind && value.kind !== kind) throw error("EINVAL"); return true;
    },
    list(path) {
      directory(path); const prefix = path === "/" ? path : path + "/";
      return [...entries.keys()].filter((name) => name.startsWith(prefix) && name !== path && !name.slice(prefix.length).includes("/"))
        .map((name) => name.slice(prefix.length));
    },
    readlink(path) { const value = entry(path); if (value.kind !== "link") throw error("EINVAL"); return value.target; },
    symlink(target, path) {
      directory(dirname(path)); if (entries.has(path)) throw error("EEXIST");
      entries.set(path, { kind: "link", target }); mutations.push(path);
    },
    rename(source, destination) { directory(dirname(destination)); entries.set(destination, entry(source)); entries.delete(source); mutations.push(destination); },
    remove(path) { entries.delete(path); mutations.push(path); },
    removeSymlink(path) { if (entry(path).kind !== "link") throw error("EINVAL"); entries.delete(path); mutations.push(path); },
    replaceSymlink(target, path) { entries.set(path, { kind: "link", target }); mutations.push(path); },
    chmod() {}, chmodDirectory() {}, chownDirectory() {}, owner: () => ({ uid: 1000, gid: 1000 }), mode: () => 0o600, assertWritableDirectory: directory,
    temporaryDirectory() { throw new Error("Not used by seed sync"); },
  };
  const put = (path: string, value: string) => { mkdir(dirname(path)); files.writeText(path, value); };
  const install = (path: string, target: string) => { mkdir(dirname(path)); files.symlink(target, path); };
  put("/seed/hub/.index.json", "pinned index bytes\n");
  put("/seed/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml", "raw parser");
  put("/seed/hub/parsers/s02-enrich/crowdsecurity/whitelists.yaml", "whitelists parser");
  put("/seed/data/crs-setup.conf", "CRS seed");
  put("/seed/patterns/grok-patterns", "patterns");
  install("/seed/parsers/s00-raw/syslog-logs.yaml", "/data/crowdsec/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml");
  install("/seed/parsers/s02-enrich/whitelists.yaml", "/data/crowdsec/hub/parsers/s02-enrich/crowdsecurity/whitelists.yaml");
  return { files, mutations, put, install };
}

test("fake filesystem bootstrap writes the fingerprint before config and logs only seed syncs", async () => {
  const f = createTestLayout(); const db = openDatabase(`${f.config.dataDir}/npc.sqlite`, f.files); migrateCore(db);
  const memory = memoryFiles(); const { files, mutations } = memory;
  const paths = { ...f.config, dataDir: "/data", crowdsecDir: "/data/crowdsec", crowdsecSeed: "/seed" };
  const lines: string[] = [];
  const cscli = createCscli({ paths, processes: { run(argv) {
    const args = argv.slice(5);
    if (args[0] === "machines" && args[1] === "add") files.writeText("/data/crowdsec/local_api_credentials.yaml", "credentials");
    const stdout = args[1] === "list" ? "[]" : args[0] === "bouncers" && args[1] === "add" ? "0123456789abcdefghijklmnopqrstuv" : "";
    return Promise.resolve({ exitCode: 0, stdout, stderr: "", durationMs: 0, stdoutTruncated: false, stderrTruncated: false });
  } } });
  const deps = { paths, files, db, cscli, secrets: createSecretBox(Buffer.alloc(32, 7)),
    settings: emptyModel().settings.security, captcha: [], logger: createLogger("test", (line) => lines.push(line)) };
  try {
    await bootstrap(deps);
    const version = seedFingerprint(files, "/seed");
    expect(files.readText("/data/crowdsec/.seed-version")).toBe(`${version}\n`);
    expect(files.readText("/data/crowdsec/.seed-ready")).toBe("1\n");
    const order = ["hub/.index.json", "data/crs-setup.conf", "parsers/s00-raw/syslog-logs.yaml", "patterns/grok-patterns", ".seed-version"]
      .map((path) => mutations.indexOf(`/data/crowdsec/${path}`));
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(mutations.indexOf("/data/crowdsec/.seed-version")).toBeLessThan(mutations.indexOf("/data/crowdsec/config.yaml"));
    expect(JSON.parse(lines[0]!) as unknown).toMatchObject({ added: 3, linked: 2, dataFiles: 1, fingerprint: version.slice(0, 12) });
    await bootstrap(deps); expect(lines).toHaveLength(1);

    files.writeText("/data/crowdsec/hub/.index.json", "operator's newer hub index");
    files.writeText("/data/crowdsec/hub/parsers/s02-enrich/crowdsecurity/whitelists.yaml", "operator modified parser");
    files.writeText("/data/crowdsec/data/crs-setup.conf", "operator modified data");
    files.remove("/data/crowdsec/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml");
    files.removeSymlink("/data/crowdsec/parsers/s00-raw/syslog-logs.yaml");
    files.remove("/data/crowdsec/.seed-version");
    await bootstrap(deps);
    expect(JSON.parse(lines[1]!) as unknown).toMatchObject({ added: 1, linked: 1, dataFiles: 0 });
    expect(files.readText("/data/crowdsec/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml")).toBe("raw parser");
    expect(files.readlink("/data/crowdsec/parsers/s00-raw/syslog-logs.yaml")).toBe("/data/crowdsec/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml");
    expect(files.readText("/data/crowdsec/hub/.index.json")).toBe("operator's newer hub index");
    expect(files.readText("/data/crowdsec/hub/parsers/s02-enrich/crowdsecurity/whitelists.yaml")).toBe("operator modified parser");
    expect(files.readText("/data/crowdsec/data/crs-setup.conf")).toBe("operator modified data");
    mutations.length = 0;
    expect(syncSeed(files, "/seed", "/data/crowdsec")).toEqual({ added: 0, linked: 0, dataFiles: 0 });
    expect(mutations).toEqual([]);
    await bootstrap(deps); expect(lines).toHaveLength(2);

    memory.put("/seed/hub/scenarios/crowdsecurity/new.yaml", "new scenario");
    memory.install("/seed/scenarios/new.yaml", "/data/crowdsec/hub/scenarios/crowdsecurity/new.yaml");
    await bootstrap(deps); expect(lines).toHaveLength(3);
    expect(files.readText("/data/crowdsec/.seed-version").trim()).not.toBe(version);

    memory.put("/seed/hub/collections/crowdsecurity/suricata.yaml", "Suricata collection");
    memory.put("/seed/hub/parsers/s01-parse/crowdsecurity/suricata-logs.yaml", "fast.log parser");
    memory.put("/seed/hub/scenarios/crowdsecurity/suricata-alerts.yaml", "Suricata scenarios");
    for (const path of ["collections/suricata.yaml", "parsers/s01-parse/suricata-logs.yaml", "scenarios/suricata-alerts.yaml"]) {
      const target = path.replace(/([^/]+)$/, "crowdsecurity/$1");
      memory.install(`/seed/${path}`, `/data/crowdsec/hub/${target}`);
    }
    await bootstrap(deps);
    const collection = "/data/crowdsec/collections/suricata.yaml";
    expect(files.readlink(collection)).toBe("/data/crowdsec/hub/collections/crowdsecurity/suricata.yaml");
    files.removeSymlink(collection); await bootstrap(deps);
    expect(files.readlink(collection)).toBe("/data/crowdsec/hub/collections/crowdsecurity/suricata.yaml");
    for (const dir of ["rules", "log", "run"]) expect(files.exists(`/data/suricata/${dir}`, "directory")).toBe(true);
    expect(JSON.parse(files.readText("/data/crowdsec/acquis.d/suricata.yaml")) as unknown).toEqual({ source: "file",
      filenames: suricataLogPatterns.map((name) => `/data/suricata/log/${name}`), exclude_regexps: ["\\.gz$"], force_inotify: true,
      labels: { type: "suricata-fastlogs" } });
    const logCount = lines.length; await bootstrap(deps); expect(lines).toHaveLength(logCount);
    await bootstrap({ ...deps, files: { ...files, mkdir(path) { if (path.startsWith("/data/suricata")) throw new Error("EACCES"); files.mkdir(path); } } });
    expect(lines).toHaveLength(logCount + 1); expect(lines.at(-1)).toContain("The IPS directory is not writable");
  } finally { db.close(); f.cleanup(); }
});

test("fingerprint includes index bytes, sorted install paths and data names, excluding local content", () => {
  const { files, put, install } = memoryFiles();
  const original = seedFingerprint(files, "/seed");
  const unordered: FileSystem = { ...files, list: (path) => files.list(path).reverse() };
  expect(seedFingerprint(unordered, "/seed")).toBe(original);
  put("/seed/hub/parsers/s00-raw/crowdsecurity/syslog-logs.yaml", "changed bytes outside the pinned index");
  put("/seed/data/crs-setup.conf", "changed data bytes");
  expect(seedFingerprint(files, "/seed")).toBe(original);
  install("/seed/collections/extra.yaml", "/data/crowdsec/hub/collections/extra.yaml");
  const linksChanged = seedFingerprint(files, "/seed"); expect(linksChanged).not.toBe(original);
  put("/seed/data/extra.bin", "data");
  const dataChanged = seedFingerprint(files, "/seed"); expect(dataChanged).not.toBe(linksChanged);
  put("/seed/hub/.index.json", "new index");
  expect(seedFingerprint(files, "/seed")).not.toBe(dataChanged);
});

test("sync preserves existing files, links and dangling links at every destination leaf", () => {
  const { files, put, install } = memoryFiles();
  put("/data/crowdsec/parsers/s00-raw/syslog-logs.yaml", "custom parser");
  install("/data/crowdsec/parsers/s02-enrich/whitelists.yaml", "/operator/missing.yaml");
  install("/data/crowdsec/hub/.index.json", "/operator/index.json");
  install("/data/crowdsec/data/crs-setup.conf", "/operator/crs.conf");
  put("/data/crowdsec/patterns/local", "local patterns");
  expect(syncSeed(files, "/seed", "/data/crowdsec")).toEqual({ added: 2, linked: 0, dataFiles: 0 });
  expect(files.readText("/data/crowdsec/parsers/s00-raw/syslog-logs.yaml")).toBe("custom parser");
  expect(files.readlink("/data/crowdsec/parsers/s02-enrich/whitelists.yaml")).toBe("/operator/missing.yaml");
  expect(files.readlink("/data/crowdsec/hub/.index.json")).toBe("/operator/index.json");
  expect(files.readlink("/data/crowdsec/data/crs-setup.conf")).toBe("/operator/crs.conf");
  expect(files.exists("/data/crowdsec/patterns/grok-patterns")).toBe(false);
});

for (const name of ["..", "../outside", "/outside", "a/../../outside", "a\\outside", "a\0outside"]) {
  test(`seed rejects an unsafe directory entry ${JSON.stringify(name)} before writing`, () => {
    const { files, mutations } = memoryFiles(); mutations.length = 0;
    const unsafe = { ...files, list: (path: string) => path === "/seed/hub" ? [name] : files.list(path) };
    expect(() => syncSeed(unsafe, "/seed", "/data/crowdsec")).toThrow();
    expect(mutations).toEqual([]);
  });
}
for (const target of ["/outside/item.yaml", "/data/crowdsec/hub/../escape.yaml", "../../hub/item.yaml", "/data/crowdsec/hub-other/a"]) {
  test(`seed rejects an unsafe symlink target ${target} before writing`, () => {
    const { files, install, mutations } = memoryFiles();
    install("/seed/collections/unsafe.yaml", target); mutations.length = 0;
    expect(() => syncSeed(files, "/seed", "/data/crowdsec")).toThrow();
    expect(mutations).toEqual([]);
  });
}

test("failed seed sync leaves its old marker and retries an interrupted copy without overwrites", () => {
  const { files, put } = memoryFiles(); put("/data/crowdsec/.seed-version", "old version\n");
  const broken = { ...files, symlink() { throw new Error("Interrupted copy"); } };
  expect(() => syncSeed(broken, "/seed", "/data/crowdsec")).toThrow("Interrupted copy");
  expect(files.readText("/data/crowdsec/.seed-version")).toBe("old version\n");
  expect(syncSeed(files, "/seed", "/data/crowdsec")).toEqual({ added: 0, linked: 2, dataFiles: 0 });
  expect(files.readText("/data/crowdsec/patterns/grok-patterns")).toBe("patterns");
  expect(files.readText("/data/crowdsec/.seed-version").trim()).toBe(seedFingerprint(files, "/seed"));
});

test("seed and destination directory symlinks cannot redirect copies outside their trees", () => {
  const source = memoryFiles();
  source.install("/seed/data/unsafe", "/data/crowdsec/hub/outside"); source.mutations.length = 0;
  expect(() => syncSeed(source.files, "/seed", "/data/crowdsec")).toThrow();
  expect(source.mutations).toEqual([]);
  const destination = memoryFiles();
  destination.install("/data/crowdsec/hub", "/outside"); destination.mutations.length = 0;
  expect(() => syncSeed(destination.files, "/seed", "/data/crowdsec")).toThrow();
  expect(destination.mutations).toEqual([]);
});
