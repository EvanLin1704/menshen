import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { ComponentNameSchema, InventorySchema, VersionTextSchema, z } from "@npc/shared";
import type { InventoryItem } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import { createFileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SecurityArea } from "../security/area";
import { readInventory } from "../app";
import { readSecuritySettings } from "../settings/service";
import { APP_VERSION } from "../version";
import { compareVersions, isNewer } from "./matching";
import { forComponent, sourceComponent } from "./sources";
import type { Source } from "./sources";
import type { IntelStore } from "./store";
import crowdsecAmd64Modules from "./crowdsec-modules.json";
import crowdsecArm64Modules from "./crowdsec-modules-arm64.json";
import { alpinePackagesFor } from "./alpine";
import type { AlpineEcosystem } from "./alpine";

const Image = z.array(z.object({ component: ComponentNameSchema, version: VersionTextSchema })).max(500);
const Npm = z.array(z.object({ name: z.string().min(1).max(214), version: VersionTextSchema,
  purl: z.string().min(1).max(512), licence: z.string().max(200) })).max(500);
export interface Package { component: string; name: string; purl: string; version: string; ecosystem: "Go" | "npm" | AlpineEcosystem }
export type Shipped = Pick<InventoryItem, "component" | "version" | "kind">;
export function packageComponent(kind: "npm" | "hub", name: string, version?: string): string {
  return `${kind}.${name.toLowerCase().replace(/[^a-z0-9.-]/g, "-").slice(0, 43)}.${createHash("sha256").update(version ? `${name}@${version}` : name).digest("hex").slice(0, 12)}`;
}
export function loadImage(path: string, files: FileSystem): Shipped[] {
  if (!files.exists(path)) return [];
  if (files.fileSize(path) > 2 * 1024 * 1024) throw new Error("Image inventory exceeds size limit");
  if (!readInventory(path, files)) return [];
  const entries = Image.parse(JSON.parse(files.readText(path)) as unknown);
  if (new Set(entries.map((entry) => entry.component)).size !== entries.length) throw new Error("Duplicate inventory component");
  return entries.map((item) => ({ ...item, kind: "image" }));
}
export function loadNpm(path: string, files: FileSystem): Package[] {
  if (!files.exists(path)) return [];
  if (files.fileSize(path) > 2 * 1024 * 1024) throw new Error("npm inventory exceeds size limit");
  return Npm.parse(JSON.parse(files.readText(path)) as unknown).map((item) => {
    const expected = `pkg:npm/${item.name.replace(/^@/, "%40")}`;
    if (item.purl !== expected && item.purl !== `${expected}@${item.version}` && item.purl !== `pkg:npm/${item.name}` && item.purl !== `pkg:npm/${item.name}@${item.version}`) throw new Error("npm purl mismatch");
    return { component: packageComponent("npm", item.name, item.version), name: item.name, purl: expected, version: item.version, ecosystem: "npm" };
  });
}
export function goPackages(shipped: Shipped[], architecture: string = process.arch): Package[] {
  const crowdsecModules = architecture === "arm64" ? crowdsecArm64Modules : crowdsecAmd64Modules;
  const result: Package[] = [];
  const add = (component: string, name: string, version: string) => result.push({ component, name, purl: `pkg:golang/${name}`, version, ecosystem: "Go" });
  for (const item of shipped) {
    const component = sourceComponent(item.component);
    if (component === "crowdsec") {
      add(item.component, "github.com/crowdsecurity/crowdsec", item.version);
      if (item.version === crowdsecModules.componentVersion) for (const mod of crowdsecModules.modules) add(item.component, mod.name, mod.version);
    }
    if (component === "lego") add(item.component, "github.com/go-acme/lego/v5", item.version);
    if (component === "bouncer") add(item.component, "github.com/crowdsecurity/cs-nginx-bouncer", item.version);
    if (component === "go") add(item.component, "stdlib", item.version.replace(/^go/, ""));
  }
  return [...new Map(result.map((item) => [`${item.component}:${item.purl}:${item.version}`, item])).values()];
}
export function createInventory(deps: { files: FileSystem; inventoryPath: string; db: DatabaseConnection; security: { hub: Pick<SecurityArea["hub"], "status"> };
  store: IntelStore; now: () => Date; npmFiles?: FileSystem; bunVersion?: string }) {
  const npmPath = join(dirname(deps.inventoryPath), "npm-inventory.json");
  const npmFiles = deps.npmFiles ?? createFileSystem({ writable: [], readOnlyFiles: [npmPath] });
  const base = (): Shipped[] => {
    const rows = loadImage(deps.inventoryPath, deps.files);
    const security = readSecuritySettings(deps.db);
    return [...rows, { component: "npc", version: APP_VERSION, kind: "runtime" },
      { component: "bun-runtime", version: deps.bunVersion ?? Bun.version, kind: "runtime" },
      { component: "coreruleset", version: "4.0.0-rc1", kind: "image" },
      { component: "geoip", version: security.geoip.edition ?? security.geoip.updatedAt ?? "unknown", kind: "data" },
      { component: "cloudflare", version: security.trustedProxies.cloudflareUpdatedAt ?? "unknown", kind: "data" },
      ...loadNpm(npmPath, npmFiles).map((item): Shipped => ({ component: item.component, version: item.version, kind: "image" }))];
  };
  return { base, packages: () => { const shipped = base(); return [...goPackages(shipped), ...alpinePackagesFor(shipped), ...loadNpm(npmPath, npmFiles)]; },
    async read(all: Source[]) {
      const shipped = base();
      const npm = loadNpm(npmPath, npmFiles);
      const labels = new Map(npm.map((item) => [item.component, item.name]));
      const hub = await deps.security.hub.status();
      const hubVersions = new Map<string, string>();
      for (const item of hub.items) if (item.localVersion && item.status !== "not_installed") {
        const label = `${item.type}/${item.name}`, component = packageComponent("hub", label);
        labels.set(component, label);
        shipped.push({ component, version: item.localVersion, kind: "hub" });
      }
      for (const item of hub.items) if (item.hubVersion) hubVersions.set(packageComponent("hub", `${item.type}/${item.name}`), item.hubVersion);
      const versions = new Map(shipped.map((item) => [item.component, item.version]));
      deps.store.refreshAdvisories(versions, [...goPackages(shipped), ...alpinePackagesFor(shipped), ...npm]);
      deps.store.refreshReleases(versions);
      const releases = deps.store.allReleases(), advisories = deps.store.allAdvisories();
      const states = deps.store.sources();
      return InventorySchema.parse({ generatedAt: deps.now().toISOString(), items: shipped.map((item) => {
        const mapped = forComponent(item.component, all);
        const statuses = states.filter((state) => mapped.some((source) => source.name === state.name));
        const latest = releases.filter((release) => release.component === item.component &&
          (release.isNewer || compareVersions(item.component, release.version, item.version) === 0))
          .sort((a, b) => compareVersions(item.component, b.version, a.version) ?? 0)[0];
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const advisory of advisories) if (advisory.component === item.component && advisory.status === "open") counts[advisory.severity]++;
        const hubVersion = hubVersions.get(item.component);
        return { ...item, label: labels.get(item.component) ?? item.component,
          latestVersion: hubVersion ?? latest?.version ?? null,
          newer: hubVersion === undefined ? latest?.isNewer ?? false : isNewer(item.component, item.version, hubVersion),
          releaseUrl: latest?.url ?? null, advisories: counts,
          sources: [...new Set(mapped.map((source) => source.kind))], sourceStatus: !statuses.length ? "none" : statuses.some((state) => state.lastStatus === "failed") ? "failed" :
            statuses.some((state) => state.lastStatus === "never" || !state.nextCheckAt || Date.parse(state.nextCheckAt) < deps.now().getTime()) ? "stale" : "ok" };
      }) });
    },
  };
}
