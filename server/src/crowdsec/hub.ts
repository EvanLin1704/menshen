import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { RuleName } from "@npc/shared";
import type { HubOperationResult, SecuritySettings } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { Cscli } from "./cscli";
import { CscliAbortedError } from "./cscli";
import { copyTree, removeTree } from "./files";

type Metadata = SecuritySettings["hub"];
export async function upgradeHub(deps: { files: FileSystem; root: string; cscli: Pick<Cscli, "hubList" | "hubUpdate" | "hubUpgrade">;
  metadata: Metadata; save: (metadata: Metadata) => void; reload: () => Promise<boolean>;
  validate: () => Promise<boolean>; healthy: () => Promise<boolean>; signal?: AbortSignal }): Promise<HubOperationResult> {
  const { files, root } = deps;
  const directories = ["hub", "collections", "parsers", "scenarios", "postoverflows", "contexts", "appsec-configs", "appsec-rules", "data"];
  const databaseFiles = ["crowdsec.db", "crowdsec.db-wal", "crowdsec.db-shm"];
  const snapshot = `hub-${randomUUID()}`;
  const directory = join(root, "snapshots", snapshot);
  const versions = async () => new Map(Object.values(await deps.cscli.hubList()).flat().map((item) => [item.name, item.local_version]));
  let before: Map<string, string | undefined>;
  try {
    deps.signal?.throwIfAborted();
    before = await versions(); files.mkdir(directory);
    for (const name of directories) if (files.exists(join(root, name))) copyTree(files, join(root, name), join(directory, name), name === "data" ? databaseFiles : []);
    deps.save({ ...deps.metadata, snapshot });
  } catch (error) { return { outcome: "failed", changed: [], error: error instanceof CscliAbortedError || deps.signal?.aborted ?
    "CrowdSec hub upgrade cancelled during shutdown; upgrade not started" : "CrowdSec hub snapshot failed; upgrade not started" }; }
  try {
    await deps.cscli.hubUpdate(); await deps.cscli.hubUpgrade();
    if (!await deps.validate() || !await deps.reload() || !await deps.healthy()) throw new Error("Hub reload failed");
    const changed = [...await versions()].filter(([name, version]) => before.get(name) !== version).map(([name]) => RuleName.parse(name)).sort();
    const now = new Date().toISOString();
    deps.save({ snapshot, lastUpdateAt: now, lastUpgradeAt: now });
    return { outcome: changed.length ? "upgraded" : "unchanged", changed };
  } catch (error) {
    const aborted = error instanceof CscliAbortedError || deps.signal?.aborted;
    try {
      for (const name of directories) {
        if (name === "data" && files.exists(join(root, name))) {
          for (const entry of files.list(join(root, name))) if (!databaseFiles.includes(entry)) removeTree(files, join(root, name, entry));
        } else removeTree(files, join(root, name));
        if (files.exists(join(directory, name))) copyTree(files, join(directory, name), join(root, name));
      }
      if (aborted) return { outcome: "failed", changed: [], error: "CrowdSec hub upgrade cancelled during shutdown; restored snapshot" };
      if (!await deps.reload() || !await deps.healthy()) throw new Error("Restore not healthy");
      return { outcome: "rolled_back", changed: [], error: "CrowdSec hub upgrade failed; restored snapshot" };
    } catch { return { outcome: "failed", changed: [], error: aborted ?
      "CrowdSec hub upgrade cancelled during shutdown; snapshot restore failed" : "CrowdSec hub upgrade and rollback failed" }; }
  }
}
