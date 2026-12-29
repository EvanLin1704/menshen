import { join } from "node:path";
import { z } from "@npc/shared";
import migrationSql from "../../../migrations/0003_certificates.sql" with { type: "text" };
export { migrationSql };
import certificate from "./fixtures/certificate.pem" with { type: "file" };
import privateKey from "./fixtures/key.pem" with { type: "file" };
import rootCertificate from "./fixtures/root.pem" with { type: "file" };
import rsa3072Ca from "./fixtures/ca-rsa3072.pem" with { type: "file" };
import p521Ca from "./fixtures/ca-p521.pem" with { type: "file" };
import p521Server from "./fixtures/server-p521.pem" with { type: "file" };
import p521Key from "./fixtures/server-p521-key.pem" with { type: "file" };
import { migrateCore } from "../../main";
import { migrateNginx } from "../../nginx/migration";
import { createTestLayout } from "../../testing/fixtures";
import { createFileSystem } from "../../adapters/fs";
import { openDatabase } from "../../adapters/sqlite";
import { createSecretBox } from "../../adapters/secrets";
import { createAcmeSettings } from "../settings";
import { createCertificateStore } from "../store";
import { createDnsCredentials } from "../dns";
import { createLegoRunner } from "../lego";
import { createCertificateService } from "../service";
import type { Logger } from "../../adapters/logger";
import type { ProcessAdapter, ProcessResult } from "../../adapters/spawn";
import type { Principal } from "../types";
import type { Hono } from "hono";
import type { ServerAdapter } from "../../adapters/serve";

const fixtureFiles = createFileSystem({ writable: [], readOnlyFiles: [certificate, privateKey, rootCertificate, rsa3072Ca, p521Ca, p521Server, p521Key] });
export const certificatePem = fixtureFiles.readText(certificate);
export const privateKeyPem = fixtureFiles.readText(privateKey);
export const chainPem = fixtureFiles.readText(rootCertificate);
export const rsa3072CaPem = fixtureFiles.readText(rsa3072Ca);
export const p521CaPem = fixtureFiles.readText(p521Ca);
export const p521ServerPem = fixtureFiles.readText(p521Server);
export const p521KeyPem = fixtureFiles.readText(p521Key);
export const admin: Principal = { kind: "user", userId: 1, role: "admin", label: "Admin" };
export const operator: Principal = { kind: "user", userId: 2, role: "operator", label: "Operator" };
export const viewer: Principal = { kind: "user", userId: 3, role: "viewer", label: "Viewer" };
export const custom = { provider: "custom" as const, name: "Fixture", certificatePem, privateKeyPem, chainPem };
export const acme = { provider: "acme" as const, name: "ACME", challenge: "http-01" as const, domainNames: ["example.test", "www.example.test"] };
export const result: ProcessResult = { exitCode: 0, durationMs: 1, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false };

export function setupFixture(options: { inUse?: () => boolean } = {}) {
  const layout = createTestLayout();
  const { files, config } = layout;
  const db = openDatabase(join(config.dataDir, "certificates.sqlite"), files);
  migrateCore(db); migrateNginx(db);
  let time = new Date("2026-10-30T12:00:00.000Z");
  const now = () => new Date(time);
  const settings = createAcmeSettings(db, files, config.dataDir, now);
  settings.write({ email: "acme@example.test", tosAcceptedAt: now().toISOString() });
  const logs: string[] = [];
  const log = (message: string, fields?: Record<string, unknown>) => { logs.push(JSON.stringify({ message, fields })); };
  const logger: Logger = { info: log, warn: log, error: log };
  const secrets = createSecretBox(Buffer.alloc(32, 1));
  const dns = createDnsCredentials(db, secrets, now);
  const store = createCertificateStore(files, config.dataDir);
  let behavior = (argv: readonly string[]): Promise<ProcessResult> => {
    const domainIndex = argv.indexOf("-d");
    const domain = z.string().parse(argv.at(domainIndex + 1));
    const prefix = join(config.dataDir, "acme", "certificates", domain.replaceAll("*", "_"));
    files.mkdir(join(config.dataDir, "acme", "certificates"));
    files.writeText(prefix + ".crt", certificatePem + chainPem);
    files.writeText(prefix + ".key", privateKeyPem);
    files.writeText(prefix + ".issuer.crt", chainPem);
    return Promise.resolve(result);
  };
  const calls: { argv: readonly string[]; env: Readonly<Record<string, string>>; timeoutMs?: number }[] = [];
  const spawn: ProcessAdapter = {
    async run(argv, options) { calls.push({ argv, env: options.env, ...(options.timeoutMs ? { timeoutMs: options.timeoutMs } : {}) }); return behavior(argv); },
    start() { throw new Error("Unexpected start"); },
  };
  const hooks: { app: Hono; stopped: boolean }[] = [];
  const serve: ServerAdapter = { startAdminServer(app) {
    const hook = { app, stopped: false }; hooks.push(hook);
    return { port: 12345, stop() { hook.stopped = true; return Promise.resolve(); } };
  } };
  const runLego = createLegoRunner({ spawn, files, serve, legoBinary: "/usr/local/bin/lego", dataDir: config.dataDir });
  const service = createCertificateService({ db, store, settings, dns, runLego, now, dataDir: config.dataDir,
    logger, usage: { isInUse: () => options.inUse?.() ?? false } });
  return { ...layout, db, now, settings, logger, logs, secrets, dns, store, runLego, service, spawn, calls, hooks,
    setTime(value: Date) { time = value; },
    setBehavior(value: typeof behavior) { behavior = value; },
    cleanup() { db.close(); layout.cleanup(); },
  };
}
