import { join } from "node:path";
import { HubItemSchema, HubOperationResultSchema, HubStatusSchema, RuleName, z } from "@npc/shared";
import type { HubItem } from "@npc/shared";
import type { CrowdsecArea } from "../crowdsec/area";
import { CscliAbortedError } from "../crowdsec/cscli";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import { readSecuritySettings } from "../settings";
import { ApiError } from "../hosts/http";
import { atomicFile } from "./download";

function removeSnapshot(files: FileSystem, path: string): void {
  try { files.readlink(path); files.removeSymlink(path); return; }
  catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "EINVAL")) throw error;
  }
  let names: string[];
  try { names = files.list(path); }
  catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "ENOTDIR")) throw error;
    files.remove(path); return;
  }
  for (const name of names) removeSnapshot(files, join(path, name));
  files.remove(path, true);
}
export function createHub(deps: { crowdsec: Pick<CrowdsecArea, "cscli" | "upgradeHub">; db: DatabaseConnection; files: FileSystem;
  root: string; now: () => Date; invalidate: () => void }) {
  let running = false;
  const status = async () => {
    const raw = await deps.crowdsec.cscli.hubList();
    const items: HubItem[] = [];
    for (const [type, rows] of Object.entries(raw)) {
      if (!HubItemSchema.shape.type.safeParse(type).success) continue;
      for (const row of rows) {
        if (!RuleName.safeParse(row.name).success) continue;
        const status = (row.status ?? "").toLowerCase();
        const installed = row.installed ?? Boolean(row.local_path || row.local_version);
        items.push(HubItemSchema.parse({ type, name: row.name,
          status: row.tainted || status.includes("tainted") ? "tainted" : status.includes("disabled") ? "disabled" :
            status.includes("update") || status.includes("upgrad") || (installed && row.up_to_date === false) ? "upgradable" :
              installed || status.includes("enabled") ? "installed" : "not_installed",
          localVersion: row.local_version || null, hubVersion: row.version || null }));
      }
    }
    return HubStatusSchema.parse({ items, ...readSecuritySettings(deps.db).hub });
  };
  const retain = () => {
    const root = join(deps.root, "snapshots");
    if (!deps.files.exists(root)) return;
    const names = deps.files.list(root).filter((name) => /^hub-[0-9a-f-]{36}$/.test(name)).sort();
    const manifest = join(root, ".npc-order.json");
    const previous = deps.files.exists(manifest) ? z.array(z.string()).max(10000).parse(JSON.parse(deps.files.readText(manifest)) as unknown) : [];
    const active = readSecuritySettings(deps.db).hub.snapshot;
    const order = [...new Set([...previous.filter((name) => names.includes(name)), ...names])].filter((name) => name !== active);
    if (active && names.includes(active)) order.push(active);
    for (const name of order.slice(0, -2)) removeSnapshot(deps.files, join(root, name));
    atomicFile(deps.files, manifest, Buffer.from(JSON.stringify(order.slice(-2))));
  };
  return { status, async operate(upgrade: boolean) {
    if (running) throw new ApiError(409, "conflict", "Hub operation already running");
    running = true;
    try {
      let result;
      if (upgrade) result = await deps.crowdsec.upgradeHub();
      else {
        try {
          const before = JSON.stringify((await status()).items);
          await deps.crowdsec.cscli.hubUpdate();
          const metadata = { ...readSecuritySettings(deps.db).hub, lastUpdateAt: deps.now().toISOString() };
          deps.db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = 'security.hub'", [JSON.stringify(metadata), metadata.lastUpdateAt]);
          result = { outcome: before === JSON.stringify((await status()).items) ? "unchanged" : "upgraded", changed: [] };
        } catch (error) { result = { outcome: "failed", changed: [], error: error instanceof CscliAbortedError ?
          "CrowdSec hub index update cancelled during shutdown" : "CrowdSec hub index update failed" }; }
      }
      retain(); deps.invalidate();
      return HubOperationResultSchema.parse(result);
    } catch (error) {
      if (error instanceof CscliAbortedError) return HubOperationResultSchema.parse({ outcome: "failed", changed: [], error: "CrowdSec hub operation cancelled during shutdown" });
      throw error;
    } finally { running = false; }
  } };
}
