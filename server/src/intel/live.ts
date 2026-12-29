import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createLogger } from "../adapters/logger";
import { createEventBus } from "../events/bus";
import { migrateCore } from "../main";
import { readSecuritySettings, readUpdatesSettings } from "../settings/service";
import { createIntelStore } from "./store";
import { createInventory } from "./inventory";
import { createScheduler } from "./scheduler";
import { createRequester } from "./request";
import imageInventory from "../../../image/inventory.json";

if (import.meta.main) {
  const layout = createTestLayout(), now = () => new Date();
  const db = openDatabase(join(layout.config.dataDir, "npc.sqlite"), layout.files); migrateCore(db);
  layout.files.writeText(layout.config.inventoryPath, JSON.stringify(imageInventory));
  const store = createIntelStore(db, now), events = createEventBus({ db, now, logger: createLogger("intel-live", () => {}) });
  const inventory = createInventory({ db, store, now, files: layout.files, inventoryPath: layout.config.inventoryPath,
    security: { hub: { status: () => Promise.resolve({ items: [], ...readSecuritySettings(db).hub }) } } });
  const scheduler = createScheduler({ store, events, logger: createLogger("intel-live"), settings: () => readUpdatesSettings(db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped: inventory.base, packages: inventory.packages, request: createRequester(fetch) });
  try {
    console.log(JSON.stringify({ imageComponents: imageInventory.length, inventoryComponents: inventory.base().length, osvPackages: inventory.packages().length }));
    const selected = process.argv.slice(2);
    const all = scheduler.definitions().filter((source) => !selected.length || selected.includes(source.name));
    if (selected.some((name) => !all.some((source) => source.name === name))) throw new Error("Unknown probe source");
    for (const source of all) console.log(JSON.stringify((await scheduler.check(source.name)).results[0]));
    console.log(JSON.stringify({ releases: store.allReleases().length, advisories: store.allAdvisories().length,
      sampleRelease: store.allReleases().find((row) => row.component === "nginx" && row.isNewer),
      sampleAdvisory: store.allAdvisories().find((row) => row.component === "nginx"),
      events: db.query("SELECT type, COUNT(*) AS count FROM events GROUP BY type") }, null, 2));
    if (!store.allReleases().length || !store.allAdvisories().length) throw new Error("Live acceptance needs both a release and an advisory");
  } finally { await scheduler.stop(); db.close(); layout.cleanup(); }
}
