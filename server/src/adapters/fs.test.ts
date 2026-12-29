import { expect, test } from "bun:test";
import { join } from "node:path";
import { assetPaths, managedRoots } from "../paths";
import { createFileSystem } from "./fs";
import { openDatabase } from "./sqlite";
import { start } from "./spawn";
import { createTestLayout, unsafeSymlinkForTest } from "../testing/fixtures";

test("managed filesystem creates private files and directories, lists, renames and removes them", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    const directory = files.temporaryDirectory(join(config.dataDir, "stage-"));
    const file = join(directory, "file");
    files.writeText(file, "private", true);
    expect(files.readText(file)).toBe("private");
    expect(files.mode(file)).toBe(0o600);
    expect(files.mode(directory)).toBe(0o700);
    expect(files.list(directory)).toEqual(["file"]);
    expect(() => files.writeText(file, "replace", true)).toThrow();
    files.chmod(file, 0o640);
    expect(files.mode(file)).toBe(0o640);
    const published = join(config.dataDir, "published");
    files.rename(directory, published);
    expect(files.readText(join(published, "file"))).toBe("private");
    files.remove(published, true);
    expect(files.exists(published)).toBe(false);
    expect(() => files.remove(config.dataDir, true)).toThrow("managed root");
    expect(() => files.rename(config.runDir, join(config.dataDir, "moved-root"))).toThrow("managed root");
    expect(() => files.temporaryDirectory(config.dataDir)).toThrow("inside a managed root");
  } finally { fixture.cleanup(); }
});

test("filesystem rejects traversal, relative paths, NUL bytes and sibling-prefix escapes", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    for (const path of ["../escape", "relative", `${config.dataDir}/../data/file`,
      `${config.dataDir}-sibling/file`, `${config.dataDir}/nul\0file`, `${config.dataDir}/..\\escape`]) {
      expect(() => files.readText(path)).toThrow();
      expect(() => files.writeText(path, "bad")).toThrow();
      expect(() => files.mkdir(path)).toThrow();
      expect(() => files.remove(path, true)).toThrow();
    }
    expect(() => createFileSystem({ writable: ["/"], readOnlyFiles: [] })).toThrow("root");
  } finally { fixture.cleanup(); }
});

test("read-only policy allows exact inventory and embedded assets without granting directory or write access", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    const inventory = join(config.dataDir, "inventory.json");
    files.writeText(inventory, "[]");
    const restricted = createFileSystem(managedRoots({ dataDir: config.runDir, runDir: config.runDir, inventoryPath: inventory }));
    expect(restricted.readText(inventory)).toBe("[]");
    expect(restricted.readText(assetPaths.placeholder)).toContain("Angular build");
    expect(restricted.readText(assetPaths.initialMigration)).toContain("CREATE TABLE settings");
    expect(() => restricted.list(config.dataDir)).toThrow("outside managed roots");
    expect(() => restricted.writeText(inventory, "bad")).toThrow("outside managed roots");
    expect(() => restricted.chmod(inventory, 0o777)).toThrow("outside managed roots");
    expect(() => restricted.remove(inventory)).toThrow("outside managed roots");
  } finally { fixture.cleanup(); }
});

test("filesystem rejects leaf, ancestor, dangling and managed-root symlinks for every operation", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    const target = join(config.runDir, "target");
    files.writeText(target, "unchanged");
    const leaf = join(config.dataDir, "leaf");
    const parent = join(config.dataDir, "parent");
    const dangling = join(config.dataDir, "dangling");
    unsafeSymlinkForTest(target, leaf);
    unsafeSymlinkForTest(config.runDir, parent);
    unsafeSymlinkForTest(join(config.runDir, "absent"), dangling);
    for (const path of [leaf, join(parent, "target"), dangling]) {
      expect(() => files.exists(path)).toThrow("symlink rejected");
      expect(() => files.readText(path)).toThrow("symlink rejected");
      expect(() => files.writeText(path, "bad")).toThrow("symlink rejected");
      expect(() => files.chmod(path, 0o777)).toThrow("symlink rejected");
      expect(() => files.remove(path)).toThrow("symlink rejected");
      expect(() => files.rename(target, path)).toThrow("symlink rejected");
    }
    expect(() => files.mkdir(join(parent, "new-directory"))).toThrow("symlink rejected");
    const aliasRoots = createFileSystem(managedRoots({ ...config, dataDir: parent }));
    expect(() => aliasRoots.mkdir(parent)).toThrow("symlink rejected");
    expect(files.readText(target)).toBe("unchanged");
    const subtree = join(config.runDir, "tree");
    files.mkdir(subtree);
    unsafeSymlinkForTest(target, join(subtree, "nested-link"));
    expect(() => files.remove(subtree, true)).toThrow("symlink rejected");
    expect(() => files.rename(subtree, join(config.dataDir, "moved-tree"))).toThrow("symlink rejected");
  } finally { fixture.cleanup(); }
});

test("SQLite database, sidecars and backup destinations obey filesystem confinement", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    expect(() => openDatabase(join(fixture.directory, "outside.sqlite"), files)).toThrow("outside managed roots");
    const path = join(config.dataDir, "main.sqlite");
    const db = openDatabase(path, files);
    try {
      db.migrate();
      expect(() => db.backupTo(join(fixture.directory, "outside.sqlite"))).toThrow("outside managed roots");
      const alias = join(config.dataDir, "backup.sqlite");
      unsafeSymlinkForTest(path, alias);
      expect(() => db.backupTo(alias)).toThrow("symlink rejected");
    } finally { db.close(); }
    const other = join(config.dataDir, "other.sqlite");
    unsafeSymlinkForTest(path, other + "-wal");
    expect(() => openDatabase(other, files)).toThrow("symlink rejected");
  } finally { fixture.cleanup(); }
});

test("symlink operations confine leaves and targets and atomically replace only symlinks", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    const first = join(config.dataDir, "gen-1");
    const second = join(config.dataDir, "gen-2");
    const current = join(config.dataDir, "current");
    files.mkdir(first); files.mkdir(second);
    files.symlink("gen-1", current);
    expect(files.readlink(current)).toBe("gen-1");
    for (let i = 0; i < 100; i++) {
      files.replaceSymlink(i % 2 ? "gen-1" : "gen-2", current);
      expect(["gen-1", "gen-2"]).toContain(files.readlink(current));
    }
    expect(files.list(config.dataDir).filter((name) => name.startsWith(".link-"))).toEqual([]);
    expect(() => files.readText(current)).toThrow("symlink rejected");
    expect(() => files.symlink("../escape", join(config.dataDir, "bad"))).toThrow();
    expect(() => files.replaceSymlink("/etc", current)).toThrow();
    expect(() => files.symlink("current", current)).toThrow();
    expect(() => files.replaceSymlink("gen-2", first)).toThrow("non-symlink");
    expect(() => files.symlink("gen-1", config.dataDir)).toThrow();
    unsafeSymlinkForTest("/etc", join(config.dataDir, "outside"));
    expect(() => files.readlink(join(config.dataDir, "outside"))).toThrow();
    expect(() => files.symlink(first, join(config.dataDir, "outside", "new"))).toThrow();
    files.replaceSymlink("gen-1", join(config.dataDir, "outside"));
    expect(files.readlink(join(config.dataDir, "outside"))).toBe("gen-1");
  } finally { fixture.cleanup(); }
});


test("concurrent observer sees only complete targets during atomic symlink flips", async () => {
  const f = createTestLayout();
  const current = join(f.config.dataDir, "current");
  const ready = join(f.config.dataDir, "observer-ready");
  f.files.mkdir(join(f.config.dataDir, "gen-1")); f.files.mkdir(join(f.config.dataDir, "gen-2"));
  f.files.symlink("gen-1", current);
  const child = start([process.execPath, "-e", 'const fs=require("node:fs");fs.writeFileSync(process.argv[2],"ready");for(let i=0;i<50000;i++){const t=fs.readlinkSync(process.argv[1]);if(t!=="gen-1"&&t!=="gen-2")process.exit(2)}', current, ready], { env: {}, timeoutMs: 5000 });
  try {
    for (let i = 0; !f.files.exists(ready); i++) {
      if (i > 1000) throw new Error("Observer did not start");
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    for (let i = 0; i < 500; i++) f.files.replaceSymlink(i % 2 ? "gen-1" : "gen-2", current);
    expect((await child.exited).exitCode).toBe(0);
  } finally { child.kill("SIGKILL"); await child.exited; f.cleanup(); }
});

test("read-only directories allow confined reads and reject all writes, traversal and symlink escapes", () => {
  const f = createTestLayout();
  try {
    const root = join(f.config.dataDir, "admin");
    const nested = join(root, "assets");
    f.files.mkdir(nested);
    f.files.writeText(join(nested, "main.js"), "asset");
    f.files.mkdir(root + "-sibling");
    f.files.writeText(join(root + "-sibling", "secret"), "secret");
    const ro = createFileSystem({ writable: [f.config.runDir], readOnlyFiles: [], readOnlyDirectories: [root] });
    expect(ro.readText(join(nested, "main.js"))).toBe("asset");
    expect(ro.list(root)).toEqual(["assets"]);
    expect(ro.exists(join(root, "missing"))).toBe(false);
    for (const operation of [() => ro.writeText(join(root, "new"), "bad"), () => ro.mkdir(join(root, "new")),
      () => ro.chmod(join(nested, "main.js"), 0o777), () => ro.remove(root, true),
      () => ro.rename(root, join(f.config.runDir, "moved")), () => ro.temporaryDirectory(join(root, "temp-")),
      () => ro.symlink("assets", join(root, "link")), () => ro.replaceSymlink("assets", join(root, "link")),
      () => ro.readText(join(root + "-sibling", "secret")), () => ro.readText(`${root}/../admin-sibling/secret`)]) expect(operation).toThrow();
    unsafeSymlinkForTest(join(root + "-sibling", "secret"), join(root, "escape"));
    unsafeSymlinkForTest(nested, join(root, "internal-link"));
    unsafeSymlinkForTest(root + "-sibling", join(root, "outside"));
    for (const path of [join(root, "escape"), join(root, "outside/secret"), join(root, "internal-link/main.js")]) expect(() => ro.readText(path)).toThrow("symlink");
    const overlap = createFileSystem({ writable: [f.config.dataDir], readOnlyFiles: [], readOnlyDirectories: [root] });
    expect(() => overlap.writeText(join(nested, "main.js"), "bad")).toThrow("read-only");
  } finally { f.cleanup(); }
});

test("bounded reader pins the regular file across rename, snapshots growth and rejects unsafe reads and symlinks", () => {
  const f = createTestLayout(), path = join(f.config.dataDir, "bounded.log"), moved = join(f.config.dataDir, "rotated.log");
  try {
    f.files.writeText(path, "first\nsecond\n");
    const handle = f.files.openReader(path);
    try {
      expect(handle.size).toBe(13); expect(handle.read(6, 7).toString()).toBe("second\n");
      expect(() => handle.read(-1, 1)).toThrow(); expect(() => handle.read(0, 65537)).toThrow();
      f.files.rename(path, moved); f.files.writeText(path, "new file");
      expect(handle.read(0, 65536).toString()).toBe("first\nsecond\n");
      f.files.writeText(moved, "first\nsecond\nthird\n");
      expect(handle.read(0, 65536).toString()).toBe("first\nsecond\n");
    } finally { handle.close(); }
    expect(() => handle.read(0, 1)).toThrow();
    f.files.remove(path); unsafeSymlinkForTest(moved, path);
    expect(() => f.files.openReader(path)).toThrow("symlink");
    expect(() => f.files.openReader(f.config.dataDir)).toThrow("regular file");
  } finally { f.cleanup(); }
});
