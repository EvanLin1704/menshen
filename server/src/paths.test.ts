import { expect, test } from "bun:test";
import { join } from "node:path";
import { managedRoots, readConfig } from "./paths";
import { prepareLayout } from "./main";
import { createFileSystem } from "./adapters/fs";
import { createTestLayout, unsafeSymlinkForTest } from "./testing/fixtures";

test("the default admin bind is 0.0.0.0:81", () => {
  expect(readConfig({}).adminBind).toEqual({ hostname: "0.0.0.0", port: 81 });
});

test("explicit paths and IPv6 admin bind are validated", () => {
  expect(readConfig({ NPC_ADMIN_BIND: "[::1]:9001", NPC_NGINX_BINARY: "/tmp/nginx" })).toMatchObject({
    nginxBinary: "/tmp/nginx", adminBind: { hostname: "::1", port: 9001 },
  });
  expect(() => readConfig({ NPC_ADMIN_BIND: "127.0.0.1:0" })).toThrow();
  expect(() => readConfig({ NPC_DATA_DIR: "relative" })).toThrow();
  expect(() => readConfig({ NPC_NGINX_BINARY: "nginx" })).toThrow();
});

test("startup creates private layout and explains permissions or symlink failures", () => {
  const fixture = createTestLayout();
  const { files, config } = fixture;
  try {
    prepareLayout(config.dataDir, config.runDir, files);
    expect(files.mode(join(config.dataDir, "keys"))).toBe(0o700);
    const alias = join(config.runDir, "linked-data");
    unsafeSymlinkForTest(config.dataDir, alias);
    expect(() => prepareLayout(alias, config.runDir, files)).toThrow("PUID");
    const unwritable = { ...config, dataDir: "/proc/npc-test-unwritable" };
    expect(() => prepareLayout(unwritable.dataDir, config.runDir, createFileSystem(managedRoots(unwritable)))).toThrow("sudo chown 1000:1000 data");
  } finally { fixture.cleanup(); }
});

test("UI path defaults to the image directory and explicit directories are read-only", () => {
  expect(readConfig({}).uiDir).toBe("/usr/share/npc/admin");
  expect(readConfig({ NPC_UI_DIR: "/tmp/admin" }).uiDir).toBe("/tmp/admin");
  expect(() => readConfig({ NPC_UI_DIR: "ui/dist/npc-ui/browser" })).toThrow();
  expect(managedRoots(readConfig({ NPC_UI_DIR: "/tmp/admin" })).readOnlyDirectories).toEqual(["/tmp/admin", "/usr/share/npc/crowdsec/seed"]);
});
