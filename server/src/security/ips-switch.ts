import { createConnection } from "node:net";
import { join } from "node:path";
import { IpsSwitchSchema } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { Logger } from "../adapters/logger";
import type { DatabaseConnection } from "../adapters/sqlite";
import { atomicFile } from "./download";

const read = (db: DatabaseConnection): boolean | null => {
  const row = db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.ips'")[0];
  return row ? IpsSwitchSchema.parse(JSON.parse(row.value) as unknown).enabled : null;
};
export const readIpsEnabled = (db: DatabaseConnection): boolean => read(db) ?? false;

export const contactLauncher = (path: string, timeoutMs = 1000): Promise<boolean> => new Promise((resolve) => {
  const socket = createConnection({ path });
  const finish = (reached: boolean) => { clearTimeout(timer); socket.destroy(); resolve(reached); };
  const timer = setTimeout(() => finish(false), timeoutMs);
  socket.once("connect", () => finish(true));
  socket.on("error", () => finish(false));
});

export function createIpsSwitch(deps: { files: FileSystem; db: DatabaseConnection; dataDir: string; now: () => Date;
  logger: Pick<Logger, "info" | "error">; contact?: () => Promise<boolean> }) {
  const root = join(deps.dataDir, "suricata"), flag = join(root, "enabled");
  const contact = async () => {
    try { return await (deps.contact?.() ?? contactLauncher(deps.files.resolve(join(root, "run/launcher.socket")))); } catch { return false; }
  };
  const publish = (enabled: boolean) => { if (enabled) atomicFile(deps.files, flag, new Uint8Array()); else deps.files.remove(flag); };
  const save = (enabled: boolean) => deps.db.execute(
    "INSERT INTO settings(key, value, updated_at) VALUES ('security.ips', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    [JSON.stringify(IpsSwitchSchema.parse({ enabled })), deps.now().toISOString()]);
  return {
    enabled: () => readIpsEnabled(deps.db),
    contact,
    set: (enabled: boolean) => {
      const before = readIpsEnabled(deps.db);
      publish(enabled);
      try { save(enabled); } catch (error) { publish(before); throw error; }
    },
    start: async () => {
      try {
        if (read(deps.db) === null) {
          const used = deps.files.exists(join(root, "log/fast.log"), "file");
          save(used);
          if (used) deps.logger.info("The IPS was in use before it had a switch and stays on");
        }
        publish(readIpsEnabled(deps.db));
      } catch { deps.logger.error("The IPS switch could not be written to the data directory"); }
      await contact();
    },
  };
}
export type IpsSwitch = ReturnType<typeof createIpsSwitch>;
