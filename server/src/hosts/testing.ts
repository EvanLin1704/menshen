import { join } from "node:path";
import { SessionInfoSchema, z } from "@npc/shared";
import { createTestLayout } from "../testing/fixtures";
import { openDatabase } from "../adapters/sqlite";
import { createFileSystem } from "../adapters/fs";
import { createLogger } from "../adapters/logger";
import { createSecretBox, loadOrCreateMasterKey } from "../adapters/secrets";
import type { ProcessAdapter } from "../adapters/spawn";
import { createApp, createAreas } from "../app";
import { migrateCore } from "../main";

export async function wiredFixture(html?: string) {
  const layout = createTestLayout();
  const config = { ...layout.config, uiDir: join(layout.config.runDir, "admin") };
  if (html !== undefined) {
    layout.files.mkdir(config.uiDir);
    layout.files.writeText(join(config.uiDir, "index.html"), html);
    layout.files.writeText(join(config.uiDir, "main-ABCD1234.js"), "export const loaded = true;");
  }
  const files = createFileSystem({ writable: [config.dataDir, config.runDir], readOnlyFiles: [], readOnlyDirectories: [config.uiDir] });
  const { managedRoots } = await import("../paths");
  const managed = createFileSystem(managedRoots(config));
  const db = openDatabase(join(config.dataDir, "npc.sqlite"), managed);
  migrateCore(db);
  const lines: string[] = [];
  const logger = createLogger("wired-test", (line) => { lines.push(line); });
  let workers = 0;
  let reject = false;
  let rollback = false;
  const spawn: ProcessAdapter = {
    run() { return Promise.resolve({ exitCode: reject ? 1 : 0, stdout: "", stderr: reject ? "unknown directive npc_broken" : "syntax is ok", durationMs: 0, stdoutTruncated: false, stderrTruncated: false }); },
    start() { throw new Error("Tests must never spawn a daemon"); },
  };
  const status = () => ({ running: true, pid: 100, restarts: 0, since: null, lastExitCode: null });
  const supervisor = { status, reload() { workers++; const success = !rollback; rollback = false; return Promise.resolve(success); } };
  const secrets = createSecretBox(loadOrCreateMasterKey(config.dataDir, managed));
  const now = () => new Date("2026-10-30T12:00:00.000Z");
  const areas = createAreas({ db, files: managed, spawn, secrets, config, now, logger }, supervisor,
    { observation: { prepare() {}, errorLog: () => Buffer.alloc(0), workers: () => [workers + 200] }, verificationMs: 1 });
  await areas.engine.ensureInitialGeneration();
  areas.auth.startup();
  const app = createApp({ areas, files: managed, uiDir: config.uiDir, nginx: status, logger });
  const raw = (path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) => app.request(`/api/v1${path}`, {
    method, headers: { ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  async function identity(email: string, password: string, setup = false) {
    const response = await raw(setup ? "/setup" : "/auth/login", "POST", setup ? { email, name: "Admin", password } : { email, password });
    if (response.status !== (setup ? 201 : 200)) throw new Error(await response.text());
    const payload: unknown = await response.json();
    const session = SessionInfoSchema.parse(setup ? payload : z.object({ kind: z.literal("session"), session: SessionInfoSchema }).parse(payload).session);
    const cookie = z.string().parse(response.headers.get("Set-Cookie")).split(";")[0] ?? "";
    return { session, cookie, request: (path: string, method = "GET", body?: unknown) => raw(path, method, body, { Cookie: cookie, "X-CSRF-Token": session.csrfToken }) };
  }
  return { app, raw, identity, areas, db, files, config, lines,
    admin: () => identity("admin@example.test", "admin-password-123", true),
    reject(value: boolean) { reject = value; }, rollbackNext() { rollback = true; },
    cleanup() { areas.certs.scheduler.stop(); areas.engine.close(); db.close(); layout.cleanup(); },
  };
}
export const proxyInput = { domainNames: ["example.test"], forwardScheme: "http", forwardHost: "127.0.0.1", forwardPort: 8088,
  certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true,
  blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] };
export const accessInput = { name: "Private", satisfyAny: false, passAuth: false,
  auth: [{ username: "tester", password: "basic-password-123" }], clients: [] };
