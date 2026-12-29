import { join } from "node:path";
import { z } from "@npc/shared";
import type { SecuritySettings } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SecretBox } from "../adapters/secrets";
import type { Config } from "../paths";
import type { Logger } from "../adapters/logger";
import type { Cscli } from "./cscli";
import { BouncerKey } from "./context";
import { atomicText, copyTree } from "./files";
import { seedFingerprint, syncSeed } from "./seed";
import { renderConfig, renderProfiles, wafScenarios, yaml } from "./config";

export const bouncerSetting = "security.bouncer_key_enc";
export const privateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"];
export const suricataLogPatterns = ["fast.log", "fast.log.*"] as const;
export function readSecret(db: DatabaseConnection, secrets: SecretBox, key: string): string | null {
  const row = db.query<{ value: string }>("SELECT value FROM settings WHERE key = ?", [key])[0];
  if (!row) return null;
  const sealed = z.string().nullable().parse(JSON.parse(row.value) as unknown);
  return sealed === null ? null : secrets.open(sealed, key);
}
export async function bootstrap(deps: { files: FileSystem; db: DatabaseConnection; secrets: SecretBox;
  paths: Config; cscli: Cscli; settings: SecuritySettings; captcha: string[]; logger: Logger }): Promise<string> {
  const { files, paths, cscli, settings, db, secrets } = deps;
  const root = paths.crowdsecDir;
  files.mkdir(root);
  const fingerprint = seedFingerprint(files, paths.crowdsecSeed);
  const marker = join(root, ".seed-version");
  const seedChanged = !files.exists(join(root, ".seed-ready")) || !files.exists(marker) || files.readText(marker).trim() !== fingerprint;
  const counts = syncSeed(files, paths.crowdsecSeed, root);
  if (seedChanged || counts.added || counts.linked || counts.dataFiles) {
    atomicText(files, join(root, ".seed-ready"), "1\n");
    deps.logger.info("CrowdSec seed synced", { ...counts, fingerprint: fingerprint.slice(0, 12) });
  }
  if (!files.exists(join(root, "patterns")) && files.exists(join(paths.crowdsecSeed, "patterns"))) {
    copyTree(files, join(paths.crowdsecSeed, "patterns"), join(root, "patterns"));
  }
  for (const dir of ["data", "acquis.d", "appsec-configs", "scenarios", "notifications", "snapshots"]) files.mkdir(join(root, dir));
  const suricata = join(paths.dataDir, "suricata");
  try { for (const dir of ["rules", "log", "run"]) files.mkdir(join(suricata, dir)); }
  catch { deps.logger.warn("The IPS directory is not writable; the IPS stays unavailable until the ips container has prepared it", { path: suricata }); }
  for (const dir of [suricata, join(suricata, "rules"), join(suricata, "log"), join(suricata, "run")]) {
    try { files.chmodDirectory(dir, 0o2770); } catch { }
  }
  files.mkdir(join(paths.dataDir, "logs"));
  const log = join(paths.dataDir, "logs/nginx-access.log");
  if (!files.exists(log)) files.writeText(log, "", true);
  atomicText(files, join(root, "config.yaml"), renderConfig(root, settings));
  atomicText(files, join(root, "profiles.yaml"), renderProfiles(deps.captcha));
  for (const [name, content] of wafScenarios) atomicText(files, join(root, "scenarios", name), content);
  atomicText(files, join(root, "simulation.yaml"), yaml({ simulation: false }));
  atomicText(files, join(root, "console.yaml"), yaml({ share_manual_decisions: false, share_tainted: false, share_custom: false, share_context: false }));
  atomicText(files, join(root, "acquis.d/nginx.yaml"), yaml({ source: "file", filenames: [log], labels: { type: "nginx" } }));
  atomicText(files, join(root, "acquis.d/suricata.yaml"), yaml({ source: "file",
    filenames: suricataLogPatterns.map((pattern) => join(paths.dataDir, "suricata/log", pattern)),
    exclude_regexps: ["\\.gz$"], force_inotify: true, labels: { type: "suricata-fastlogs" } }));
  atomicText(files, join(root, "acquis.d/appsec.yaml"), yaml({ source: "appsec", listen_addr: "127.0.0.1:7422", path: "/", appsec_configs: ["npc/main"], labels: { type: "appsec" } }));
  const machines = await cscli.machinesList();
  if (!files.exists(join(root, "local_api_credentials.yaml")) || !machines.some((machine) => machine.machineId === "npc" && machine.isValidated)) await cscli.machinesAdd();
  files.chmod(join(root, "local_api_credentials.yaml"), 0o600);
  let key = readSecret(db, secrets, bouncerSetting);
  const bouncer = (await cscli.bouncersList()).find((item) => item.name === "npc-nginx");
  if (!key || !bouncer || bouncer.revoked) {
    if (bouncer) await cscli.bouncersDelete();
    key = await cscli.bouncersAdd();
    db.execute("INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
      [bouncerSetting, JSON.stringify(secrets.seal(key, bouncerSetting)), new Date().toISOString()]);
  }
  if (settings.communityBlocklist && !files.exists(join(root, "online_api_credentials.yaml"))) await cscli.capiRegister();
  return BouncerKey.parse(key);
}
export async function reconcilePrivateAllowlist(cscli: Cscli): Promise<boolean> {
  let changed = false;
  let list = (await cscli.allowlistsList()).find((item) => item.name === "npc-private");
  if (!list) {
    await cscli.allowlistsCreate("npc-private", "Private networks and loopback");
    list = (await cscli.allowlistsList()).find((item) => item.name === "npc-private");
  }
  for (const range of privateRanges) if (!list?.items?.some((item) => item.value === range)) {
    await cscli.allowlistsAdd("npc-private", range); changed = true;
  }
  return changed;
}
