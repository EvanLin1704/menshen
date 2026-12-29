import { join } from "node:path";
import type { FileSystem } from "../adapters/fs";
import type { NginxSupervisor } from "../supervisor/nginx";
import type { Logger } from "../adapters/logger";

export function createLogRotation(deps: { files: FileSystem; dataDir: string; nginx: Pick<NginxSupervisor, "reopen">; logger: Logger; limitBytes?: number }) {
  const path = join(deps.dataDir, "logs/nginx-access.log");
  let timer: ReturnType<typeof setInterval> | undefined;
  let pending = false;
  const check = () => {
    if (pending) { pending = !deps.nginx.reopen(); return; }
    if (!deps.files.exists(path) || deps.files.fileSize(path) < (deps.limitBytes ?? 64 * 1024 * 1024)) return;
    deps.files.rename(path, path + ".1");
    deps.files.writeText(path, "", true);
    pending = !deps.nginx.reopen();
    deps.logger.info("CrowdSec access log rotated");
  };
  return { check, start() {
    timer ??= setInterval(() => { try { check(); } catch { deps.logger.error("CrowdSec access log rotation failed"); } }, 60000);
    timer.unref();
  }, stop() { clearInterval(timer); timer = undefined; } };
}
