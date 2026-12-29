import type { Services } from "../app";
import type { SecurityArea } from "../security/area";
import type { ConfigEngine } from "../nginx/engine";
import { createEventBus } from "../events/bus";
import type { EventBus } from "../events/bus";
import { readSecret } from "../crowdsec/bootstrap";
import { readUpdatesSettings, updatesSecretKeys } from "../settings/service";
import { createIntelStore } from "./store";
import { createInventory } from "./inventory";
import { createRequester } from "./request";
import { createScheduler, systemClock } from "./scheduler";
export { registerUpdates } from "./routes";

export function createIntelArea(deps: Services & { security: SecurityArea; engine: ConfigEngine; events?: EventBus }) {
  const store = createIntelStore(deps.db, deps.now);
  const events = deps.events ?? createEventBus(deps);
  const inventory = createInventory({ ...deps, inventoryPath: deps.config.inventoryPath, store });
  const scheduler = createScheduler({ store, events, logger: deps.logger, settings: () => readUpdatesSettings(deps.db),
    credentials: () => ({ githubToken: readSecret(deps.db, deps.secrets, updatesSecretKeys.githubToken), nvdKey: readSecret(deps.db, deps.secrets, updatesSecretKeys.nvdApiKey) }),
    shipped: inventory.base, packages: inventory.packages, request: createRequester(deps.fetch ?? fetch),
    clock: { ...systemClock, now: deps.now }, onError: () => deps.logger.error("Update intelligence check failed") });
  const securityClose = deps.security.close.bind(deps.security), engineClose = deps.engine.close.bind(deps.engine);
  deps.security.close = () => { void scheduler.stop(); securityClose(); };
  deps.engine.close = () => { void scheduler.stop(); engineClose(); };
  return { store, events, scheduler, inventory: () => inventory.read(scheduler.definitions()),
    refresh() { const versions = new Map(inventory.base().map((item) => [item.component, item.version])); store.refreshAdvisories(versions, inventory.packages()); store.refreshReleases(versions); } };
}
export type IntelArea = ReturnType<typeof createIntelArea>;
