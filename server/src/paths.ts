import { isAbsolute, resolve } from "node:path";
import { z } from "@npc/shared";
import initialMigration from "../migrations/0001_init.sql" with { type: "file" };
import placeholder from "./ui/placeholder.html" with { type: "file" };

export const assetPaths = {
  initialMigration,
  placeholder: z.string().parse(placeholder),
};

export interface ManagedRoots {
  writable: readonly string[];
  readOnlyFiles: readonly string[];
  readOnlyDirectories?: readonly string[];
}

const absolutePath = z.string().refine((path) => isAbsolute(path) && !path.includes("\0"), "Expected an absolute path");
const ConfigSchema = z.object({
  NPC_DATA_DIR: absolutePath.default("/data"),
  NPC_RUN_DIR: absolutePath.default("/run/npc"),
  NPC_NGINX_BINARY: absolutePath.default("/usr/local/sbin/nginx"),
  NPC_NGINX_CONFIG: absolutePath.default("/etc/nginx/nginx.conf"),
  NPC_NGINX_TEST_CONFIG: absolutePath.default("/etc/nginx/nginx-test.conf"),
  NPC_LEGO_BINARY: absolutePath.default("/usr/local/bin/lego"),
  NPC_CROWDSEC_BINARY: absolutePath.default("/usr/local/bin/crowdsec"),
  NPC_CSCLI_BINARY: absolutePath.default("/usr/local/bin/cscli"),
  NPC_CROWDSEC_SEED: absolutePath.default("/usr/share/npc/crowdsec/seed"),
  NPC_OPENSSL_BINARY: absolutePath.default("/usr/local/bin/openssl"),
  NPC_INVENTORY_PATH: absolutePath.default("/etc/npc/inventory.json"),
  NPC_UI_DIR: absolutePath.default("/usr/share/npc/admin"),
  NPC_ADMIN_BIND: z.string().default("0.0.0.0:81"),
});

export function readConfig(env: Record<string, string | undefined>) {
  const values = ConfigSchema.parse(env);
  const bind = /^(\[[\da-fA-F:]+\]|[^:\s]+):(\d+)$/.exec(values.NPC_ADMIN_BIND);
  if (!bind?.[1] || !bind[2]) throw new Error("NPC_ADMIN_BIND must be hostname:port (or [IPv6]:port)");
  const port = z.coerce.number().int().min(1).max(65535).parse(bind[2]);
  return {
    dataDir: resolve(values.NPC_DATA_DIR), runDir: resolve(values.NPC_RUN_DIR),
    nginxBinary: values.NPC_NGINX_BINARY, nginxConfig: values.NPC_NGINX_CONFIG,
    nginxTestConfig: values.NPC_NGINX_TEST_CONFIG, legoBinary: values.NPC_LEGO_BINARY,
    crowdsecBinary: values.NPC_CROWDSEC_BINARY, cscliBinary: values.NPC_CSCLI_BINARY,
    crowdsecSeed: values.NPC_CROWDSEC_SEED, crowdsecDir: joinCrowdsec(values.NPC_DATA_DIR),
    opensslBinary: values.NPC_OPENSSL_BINARY, inventoryPath: values.NPC_INVENTORY_PATH,
    uiDir: resolve(values.NPC_UI_DIR),
    adminBind: { hostname: bind[1].replace(/^\[|\]$/g, ""), port },
  };
}
export type Config = ReturnType<typeof readConfig>;

const joinCrowdsec = (dataDir: string) => resolve(dataDir, "crowdsec");

export function managedRoots(config: Pick<Config, "dataDir" | "runDir" | "inventoryPath"> & Partial<Pick<Config, "uiDir" | "crowdsecSeed">>): ManagedRoots {
  return { writable: [config.dataDir, config.runDir],
    readOnlyDirectories: [config.uiDir ?? "/usr/share/npc/admin", config.crowdsecSeed ?? "/usr/share/npc/crowdsec/seed"],
    readOnlyFiles: [config.inventoryPath, assetPaths.initialMigration, assetPaths.placeholder, "/etc/resolv.conf", "/etc/hosts",
      "/usr/bin/suricata", "/etc/npc/suricata/suricata.yaml"] };
}
