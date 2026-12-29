import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { createFileSystem } from "../adapters/fs";
import { managedRoots, readConfig } from "../paths";

export function createTestLayout() {
  const directory = mkdtempSync("/tmp/npc-t03-test-");
  const config = readConfig({ NPC_DATA_DIR: join(directory, "data"), NPC_RUN_DIR: join(directory, "run"),
    NPC_INVENTORY_PATH: join(directory, "data", "inventory.json") });
  const files = createFileSystem(managedRoots(config));
  files.mkdir(config.dataDir); files.mkdir(config.runDir);
  return { directory, config, files, cleanup() {
    rmSync(directory, { recursive: true, force: true });
  } };
}

export function unsafeSymlinkForTest(target: string, path: string): void {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Security tests deliberately bypass the adapter to construct symlinks that its operations must reject.
  symlinkSync(target, path);
}
