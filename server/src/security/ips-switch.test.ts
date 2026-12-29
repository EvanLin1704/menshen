import { expect, test } from "bun:test";
import { createServer } from "node:net";
import { join } from "node:path";
import { updatesFixture } from "../updates/testing";
import { contactLauncher, createIpsSwitch, readIpsEnabled } from "./ips-switch";

function fixture() {
  const f = updatesFixture(), root = join(f.config.dataDir, "suricata"), flag = join(root, "enabled");
  for (const directory of ["rules", "log", "run"]) f.files.mkdir(join(root, directory));
  let contacts = 0;
  const power = createIpsSwitch({ ...f, dataDir: f.config.dataDir, contact: () => { contacts++; return Promise.reject(new Error("absent")); } });
  return { ...f, root, flag, power, contacts: () => contacts };
}

test("a new installation starts with the IPS off, and the flag file follows every change", async () => {
  const f = fixture();
  try {
    expect(f.power.enabled()).toBe(false);
    await f.power.start(); expect(f.power.enabled()).toBe(false); expect(f.files.exists(f.flag)).toBe(false); expect(f.contacts()).toBe(1);
    f.power.set(true); expect(readIpsEnabled(f.db)).toBe(true); expect(f.files.exists(f.flag, "file")).toBe(true);
    f.files.remove(f.flag); await f.power.start(); expect(f.files.exists(f.flag, "file")).toBe(true);
    f.power.set(false); expect(readIpsEnabled(f.db)).toBe(false); expect(f.files.exists(f.flag)).toBe(false);
    f.files.writeText(f.flag, ""); await f.power.start(); expect(f.files.exists(f.flag)).toBe(false);
    expect(await f.power.contact()).toBe(false);
  } finally { f.cleanup(); }
});

test("an installation whose IPS already ran stays on after the upgrade, once", async () => {
  const f = fixture();
  try {
    f.files.writeText(join(f.root, "log/fast.log"), "");
    await f.power.start(); expect(f.power.enabled()).toBe(true); expect(f.files.exists(f.flag, "file")).toBe(true);
    f.power.set(false); await f.power.start(); expect(f.power.enabled()).toBe(false); expect(f.files.exists(f.flag)).toBe(false);
  } finally { f.cleanup(); }
});

test("a failed database write restores the previous flag, and an unwritable directory does not stop the start", async () => {
  const f = fixture();
  try {
    const broken = createIpsSwitch({ ...f, dataDir: f.config.dataDir, contact: () => Promise.resolve(true),
      db: { ...f.db, query: f.db.query.bind(f.db), execute() { throw new Error("disk full"); } } });
    expect(() => broken.set(true)).toThrow("disk full"); expect(f.files.exists(f.flag)).toBe(false);
    f.power.set(true);
    const blocked = createIpsSwitch({ ...f, dataDir: f.config.dataDir, contact: () => Promise.resolve(true),
      files: { ...f.files, writeFile() { throw new Error("read-only"); } } });
    await blocked.start(); expect(f.lines.join("")).toContain("IPS switch could not be written");
  } finally { f.cleanup(); }
});

test("the launcher counts as present only while it listens", async () => {
  const f = fixture(), path = join(f.root, "run/launcher.socket");
  try {
    expect(await contactLauncher(path)).toBe(false);
    const server = createServer((peer) => peer.destroy());
    await new Promise<void>((resolve) => server.listen(path, resolve));
    expect(await contactLauncher(path)).toBe(true);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    expect(await contactLauncher(path)).toBe(false);
  } finally { f.cleanup(); }
});
