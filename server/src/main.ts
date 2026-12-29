import { join } from "node:path";
import { managedRoots, readConfig } from "./paths";
import { createFileSystem } from "./adapters/fs";
import type { FileSystem } from "./adapters/fs";
import { createLogger } from "./adapters/logger";
import { openDatabase } from "./adapters/sqlite";
import { startAdminServer } from "./adapters/serve";
import { ensureBootstrapCertificate } from "./bootstrap/cert";
import { createSecretBox, loadOrCreateMasterKey } from "./adapters/secrets";
import * as spawn from "./adapters/spawn";
import type { DatabaseConnection } from "./adapters/sqlite";
import authSql from "../migrations/0002_auth.sql" with { type: "text" };
import certsSql from "../migrations/0003_certificates.sql" with { type: "text" };
import importSql from "../migrations/0005_import.sql" with { type: "text" };
import passkeysSql from "../migrations/0007_passkeys.sql" with { type: "text" };
import clientCaSql from "../migrations/0008_certificates_client_ca.sql" with { type: "text" };
import intelSql from "../migrations/0009_intel.sql" with { type: "text" };
import notificationsSql from "../migrations/0010_notifications.sql" with { type: "text" };
import advisoryStatusSql from "../migrations/0011_advisory_status.sql" with { type: "text" };
import alpineSourcesSql from "../migrations/0012_alpine_sources.sql" with { type: "text" };
import metricsSql from "../migrations/0013_metrics.sql" with { type: "text" };
import generalSettingsSql from "../migrations/0014_general_settings.sql" with { type: "text" };
import accessLogSql from "../migrations/0018_access_log.sql" with { type: "text" };
import mcpSql from "../migrations/0019_mcp.sql" with { type: "text" };
import mcpProposalsSql from "../migrations/0020_mcp_proposals.sql" with { type: "text" };
import healthNotificationsSql from "../migrations/0022_health_notifications.sql" with { type: "text" };
import ipsSql from "../migrations/0016_ips.sql" with { type: "text" };
import { migrateNginx } from "./nginx/migration";
import { NginxSupervisor } from "./supervisor/nginx";
import { createApp, createAreas, createAreaEvents, readInventory } from "./app";
import type { EventBus } from "./events/bus";
import type { Logger } from "./adapters/logger";
import { emitSafely, integrityCheckFailed } from "./events/emitters";

import { createCrowdsecArea } from "./crowdsec/area";
import { removeStaleMetricsSocket } from "./metrics";
import { removeStaleStreamSockets } from "./nginx/stream-sockets";
import { createBackupStorage, prepareRestoredRuntime, restorePendingAllowlists } from "./backup/service";

import { createAccessLogRotation } from "./logs/rotation";
import { parseOwner, prepareDataDirectory } from "./prepare-data";

const logger = createLogger("npc");

export function prepareLayout(dataDir: string, runDir: string, files: FileSystem): void {
  try {
    for (const directory of [dataDir, runDir, ...["certs", "keys", "backups", "crowdsec", "geoip"].map((name) => join(dataDir, name))]) {
      files.mkdir(directory);
      files.assertWritableDirectory(directory);
    }
    const accessDir = join(dataDir, "logs/access");
    files.mkdir(accessDir);
    files.chmodDirectory(accessDir, 0o750);
    const probePath = join(runDir, `.npc-write-probe-${process.pid}`);
    files.writeText(probePath, "", true);
    files.remove(probePath);
  } catch (error) {
    throw new Error(`Cannot write data/run layout (${dataDir}, ${runDir}). The data directory must be writable for PUID:PGID (default 1000:1000), for example: sudo chown 1000:1000 data. ${String(error)}`);
  }
}

export function migrateCore(db: DatabaseConnection): void {
  db.migrate();
  db.migrate([{ name: "0002_auth.sql", sql: authSql }]);
  db.migrate([{ name: "0003_certificates.sql", sql: certsSql }]);
  migrateNginx(db);
  db.migrate([{ name: "0007_passkeys.sql", sql: passkeysSql }]);
  db.migrate([{ name: "0008_certificates_client_ca.sql", sql: clientCaSql }]);
  db.migrate([{ name: "0009_intel.sql", sql: intelSql }]);
  db.migrate([{ name: "0010_notifications.sql", sql: notificationsSql }]);
  db.migrate([{ name: "0011_advisory_status.sql", sql: advisoryStatusSql }]);
  db.migrate([{ name: "0012_alpine_sources.sql", sql: alpineSourcesSql }]);
  db.migrate([{ name: "0013_metrics.sql", sql: metricsSql }]);
  db.migrate([{ name: "0014_general_settings.sql", sql: generalSettingsSql }]);
  db.migrate([{ name: "0016_ips.sql", sql: ipsSql }]);
  db.migrate([{ name: "0018_access_log.sql", sql: accessLogSql }]);
  db.migrate([{ name: "0019_mcp.sql", sql: mcpSql }]);
  db.migrate([{ name: "0020_mcp_proposals.sql", sql: mcpProposalsSql }]);
  db.migrate([{ name: "0022_health_notifications.sql", sql: healthNotificationsSql }]);
  db.migrate([{ name: "0005_import.sql", sql: importSql }]);
}

export function checkStartupIntegrity(db: DatabaseConnection, events?: EventBus, log: Logger = logger): boolean {
  let result: string[];
  try { result = db.query<{ integrity_check: string }>("PRAGMA integrity_check").map((row) => row.integrity_check); }
  catch { result = ["PRAGMA integrity_check could not complete"]; }
  if (result.length === 1 && result[0] === "ok") return true;
  emitSafely(events, log, () => integrityCheckFailed(result));
  log.error("Database integrity check failed");
  return false;
}

export async function main(): Promise<void> {
  const config = readConfig(process.env);
  const files = createFileSystem(managedRoots(config));
  prepareLayout(config.dataDir, config.runDir, files);
  process.umask(0o077);
  const restored = createBackupStorage({ files, dataDir: config.dataDir, logger, now: () => new Date() }).applyPending();
  if (restored) logger.info("Backup restored", { createdAt: restored.createdAt, appVersion: restored.appVersion });
  await ensureBootstrapCertificate(config.dataDir, config.opensslBinary, files);
  const db = openDatabase(join(config.dataDir, "npc.sqlite"), files);
  const now = () => new Date();
  const events = createAreaEvents({ db, now, logger });
  const nginx = new NginxSupervisor({ paths: config, termAfterMs: 3000, killAfterMs: 4000, events, now: () => now().getTime(),
    beforeStart: () => { removeStaleMetricsSocket(files, logger); removeStaleStreamSockets(files, logger); } });
  let accessRotation: ReturnType<typeof createAccessLogRotation> | undefined;
  let crowdsec: ReturnType<typeof createCrowdsecArea> | undefined;
  let admin: ReturnType<typeof startAdminServer> | undefined;
  let areas: ReturnType<typeof createAreas> | undefined;
  try {
    migrateCore(db);
    prepareRestoredRuntime({ db, files, dataDir: config.dataDir });
    if (!checkStartupIntegrity(db, events, logger)) throw new Error("Database integrity check failed");
    const secrets = createSecretBox(loadOrCreateMasterKey(config.dataDir, files));
    const services = { db, files, spawn, secrets, logger, now, config, events };
    areas = createAreas(services, nginx);
    crowdsec = createCrowdsecArea({ db, files, processes: spawn, secrets, paths: config, logger, nginx,
      events, now, settings: areas.settings });
    areas.engine.connectCrowdsec(crowdsec);
    areas.security.connectCrowdsec(crowdsec);
    await crowdsec.bootstrap();
    await areas.engine.ensureInitialGeneration();
    accessRotation = createAccessLogRotation({ files, dataDir: config.dataDir, nginx, logger, settings: areas.settings });
    accessRotation.start();
    nginx.start();
    areas.metrics.start();
    await crowdsec.start();
    await restorePendingAllowlists({ files, dataDir: config.dataDir, cscli: crowdsec.cscli, now });
    await areas.security.streamBans.start();
    await areas.security.ips.start();
    areas.auth.startup();
    areas.proposals.startup();
    void areas.certs.scheduler.start().catch(() => logger.error("Certificate scheduler startup failed"));
    areas.updates.start();
    areas.health.start();
    const inventory = readInventory(config.inventoryPath, files);
    const app = createApp({ areas, files, uiDir: config.uiDir, logger, restart: () => stop(), nginx: () => nginx.status(), crowdsec: () => {
      const { running, pid, restarts, lapi } = crowdsec!.status();
      return { running, pid, restarts, lapi };
    }, ...(inventory ? { inventory } : {}) });
    admin = startAdminServer(app, config.adminBind);
    logger.info("npc started", { admin: config.adminBind });
  } catch (error) {
    accessRotation?.stop();
    await areas?.health.stop();
    areas?.proposals.close();
    await areas?.security.streamBans.stop();
    areas?.certs.scheduler.stop();
    await areas?.metrics.stop();
    areas?.live.stop();
    await areas?.updates.stop();
    await areas?.notify.stop();
    areas?.security.close();
    await admin?.stop();
    areas?.engine.close();
    await crowdsec?.stop();
    await nginx.stop();
    db.close();
    throw error;
  }
  let shutdown: Promise<void> | undefined;
  const stop = () => {
    shutdown ??= (async () => {
      logger.info("shutdown started");
      accessRotation?.stop();
      await areas?.health.stop();
      areas?.proposals.close();
      await areas?.security.streamBans.stop();
      areas?.certs.scheduler.stop();
      await areas?.metrics.stop();
      areas?.live.stop();
      await areas?.updates.stop();
    await areas?.notify.stop();
      areas?.security.close();
      await admin?.stop();
      areas?.engine.close();
      await crowdsec?.stop();
      await nginx.stop();
      db.close();
      logger.info("shutdown complete");
      process.exitCode = 0;
    })();
    void shutdown.catch((error: unknown) => { logger.error("shutdown failed", { error: String(error) }); process.exitCode = 1; });
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}

export function reportStartupFailure(error: unknown): void {
  logger.error("startup failed; verify data ownership and PUID/PGID", { error: String(error) });
  process.exitCode = 1;
}

export function prepareData(args: readonly string[]): void {
  const config = readConfig(process.env);
  prepareDataDirectory(config.dataDir, parseOwner(args), createFileSystem(managedRoots(config)), logger);
}

if (import.meta.main) {
  if (process.argv[2] === "prepare-data") {
    try { prepareData(process.argv.slice(3)); } catch (error) { reportStartupFailure(error); }
  } else void main().catch(reportStartupFailure);
}
