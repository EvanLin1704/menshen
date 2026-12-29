import { expect, test } from "bun:test";
import { createLogger } from "./adapters/logger";
import { parseOwner, prepareDataDirectory } from "./prepare-data";
import { createTestLayout } from "./testing/fixtures";

function run(uid: number, entries: string[] | Error, chown?: Error) {
  const changes: string[] = [];
  const lines: string[] = [];
  const result = prepareDataDirectory("/data", { uid: 1000, gid: 1001 }, {
    owner: () => ({ uid, gid: uid }),
    list: () => { if (entries instanceof Error) throw entries; return entries; },
    chownDirectory(path, owner, group) { if (chown) throw chown; changes.push(`${path} ${owner}:${group}`); },
  }, createLogger("prepare", (line) => { lines.push(line); }));
  return { result, changes, log: lines.join("") };
}

test("a directory Docker has just created is handed to the configured user", () => {
  for (const entries of [[], ["suricata"], ["suricata", "lost+found"]]) {
    expect(run(0, entries)).toMatchObject({ result: "prepared", changes: ["/data 1000:1001"] });
  }
  expect(run(1002, []).changes).toEqual(["/data 1000:1001"]);
});

test("an installation with data and a directory with the right owner stay as they are", () => {
  expect(run(0, ["npc.sqlite", "suricata"])).toEqual({ result: "in use", changes: [], log: "" });
  expect(run(1000, new Error("not listed"))).toEqual({ result: "ready", changes: [], log: "" });
});

test("a directory that cannot be read or changed is reported and does not stop the start", () => {
  for (const attempt of [run(1002, new Error("EACCES")), run(0, [], new Error("EPERM"))]) {
    expect(attempt).toMatchObject({ result: "failed", changes: [] });
    expect(attempt.log).toContain("ownership left unchanged");
  }
});

test("the owner is two plain numbers", () => {
  expect(parseOwner(["1000", "0"])).toEqual({ uid: 1000, gid: 0 });
  for (const args of [[], ["1000"], ["1000", ""], ["1000", "users"], ["-1", "1000"], ["1e3", "1000"], ["4294967295", "1000"], ["1", "2", "3"]]) {
    expect(() => parseOwner(args)).toThrow("Usage");
  }
});

test("the filesystem reads the owner of a directory and changes only directories inside managed roots", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    files.mkdir(config.dataDir);
    const owner = files.owner(config.dataDir);
    expect(owner.uid).toBe(process.getuid?.() ?? -1);
    files.chownDirectory(config.dataDir, owner.uid, owner.gid);
    files.writeText(`${config.dataDir}/file`, "x");
    expect(() => files.chownDirectory(`${config.dataDir}/file`, owner.uid, owner.gid)).toThrow("Expected a directory");
    expect(() => files.chownDirectory("/etc", owner.uid, owner.gid)).toThrow("outside managed roots");
  } finally { fixture.cleanup(); }
});
