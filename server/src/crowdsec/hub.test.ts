import { expect, test } from "bun:test";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { upgradeHub } from "./hub";

test("hub upgrade snapshots hub and installed links and restores all config directories after failed health", async () => {
  const f = createTestLayout(); const root = join(f.config.dataDir, "crowdsec");
  try {
    f.files.mkdir(join(root, "hub")); f.files.mkdir(join(root, "appsec-rules"));
    f.files.writeText(join(root, "hub/rule.yaml"), "before");
    f.files.symlink(join(root, "hub/rule.yaml"), join(root, "appsec-rules/rule.yaml"));
    f.files.mkdir(join(root, "data"));
    f.files.writeText(join(root, "data/crowdsec.db"), "live database");
    f.files.writeText(join(root, "data/crs-setup.conf"), "old asset");
    f.files.writeFile(join(root, "data/geo.mmdb"), new Uint8Array([0, 255, 128]));
    let health = 0; let reloads = 0;
    const outcome = await upgradeHub({ files: f.files, root, metadata: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null }, save() {},
      cscli: { hubList: () => Promise.resolve({ "appsec-rules": [{ name: "test/rule", local_version: "1" }] }), hubUpdate: () => Promise.resolve(),
        hubUpgrade() { f.files.writeText(join(root, "data/crs-setup.conf"), "new asset"); f.files.writeText(join(root, "hub/rule.yaml"), "broken"); f.files.writeText(join(root, "appsec-rules/extra.yaml"), "new"); return Promise.resolve(); } },
      validate: () => Promise.resolve(true), reload: () => { reloads++; return Promise.resolve(true); }, healthy: () => Promise.resolve(++health > 1) });
    expect(f.files.readText(join(root, "data/crs-setup.conf"))).toBe("old asset");
    expect(f.files.readText(join(root, "data/crowdsec.db"))).toBe("live database");
    expect([...f.files.readFile(join(root, "data/geo.mmdb"))]).toEqual([0, 255, 128]);
    expect(outcome.outcome).toBe("rolled_back"); expect(reloads).toBe(2);
    expect(f.files.readText(join(root, "hub/rule.yaml"))).toBe("before");
    expect(f.files.readlink(join(root, "appsec-rules/rule.yaml"))).toBe(join(root, "hub/rule.yaml"));
    expect(f.files.exists(join(root, "appsec-rules/extra.yaml"))).toBe(false);
  } finally { f.cleanup(); }
});

test("shutdown during hub validation restores the snapshot without restarting the stopping supervisor", async () => {
  const f = createTestLayout(); const root = join(f.config.dataDir, "crowdsec");
  const shutdown = new AbortController(); let reloads = 0;
  try {
    f.files.mkdir(join(root, "hub")); f.files.writeText(join(root, "hub/item.yaml"), "before");
    const outcome = await upgradeHub({ files: f.files, root, signal: shutdown.signal,
      metadata: { snapshot: null, lastUpdateAt: null, lastUpgradeAt: null }, save() {},
      cscli: { hubList: () => Promise.resolve({}), hubUpdate: () => Promise.resolve(), hubUpgrade() {
        f.files.writeText(join(root, "hub/item.yaml"), "interrupted"); return Promise.resolve();
      } },
      validate() { shutdown.abort(); return Promise.resolve(false); },
      reload() { reloads++; return Promise.resolve(false); }, healthy: () => Promise.resolve(false) });
    expect(outcome).toMatchObject({ outcome: "failed", changed: [], error: "CrowdSec hub upgrade cancelled during shutdown; restored snapshot" });
    expect(f.files.readText(join(root, "hub/item.yaml"))).toBe("before"); expect(reloads).toBe(0);
  } finally { f.cleanup(); }
});
