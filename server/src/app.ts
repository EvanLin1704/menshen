import { randomBytes } from "node:crypto";
import { extname, join } from "node:path";
import { Hono } from "hono";
import { ApiErrorCode, ApiErrorSchema, HealthzSchema } from "@npc/shared";
import { APP_VERSION } from "./version";
import type { CrowdsecHealth } from "@npc/shared";
import { z } from "@npc/shared";
import { assetPaths } from "./paths";
import { defaultFileSystem } from "./adapters/fs";
import type { FileSystem } from "./adapters/fs";
import { createLogger, requestLogger } from "./adapters/logger";
import type { Logger } from "./adapters/logger";
import type { NginxStatus, NginxSupervisor } from "./supervisor/nginx";
import type { DatabaseConnection } from "./adapters/sqlite";
import type { ProcessAdapter } from "./adapters/spawn";
import type { SecretBox } from "./adapters/secrets";
import type { Config } from "./paths";
import { AuthError, createAuthArea, noBody, query, requestMeta } from "./auth";
import { createCertificatesArea } from "./certs";
import { createConfigEngine } from "./nginx/engine";
import type { EngineDependencies } from "./nginx/engine";
import { registerNginx } from "./nginx/routes";
import { createCertificateUsage, createHostsServices, registerHosts } from "./hosts";
import { createSettingsStore, registerSettings } from "./settings";
import { ApiError, validationIssues } from "./hosts/http";
import { createSecurityArea } from "./security/area";
import { registerSecurity } from "./security/routes";
import { createIntelArea, registerUpdates } from "./intel/area";
import type { Fetch } from "./security/common";
import { createEventBus } from "./events/bus";
import type { EventBus } from "./events/bus";

export { createEventBus as createAreaEvents } from "./events/bus";
import { createNotifyArea, registerNotifications } from "./notify/area";
import { createUpdatesScheduler } from "./updates/scheduler";
import { createUpdateOperations } from "./updates/operations";
import { createBackupService } from "./backup/service";
import { registerBackup } from "./backup/routes";
import { createCscli } from "./crowdsec/cscli";

import { createMetricsArea, registerMetrics } from "./metrics";
import { createHealthArea, registerHealth } from "./health";
import { createAccessLogReader } from "./logs/reader";
import { registerAccessLogs } from "./logs/routes";
import { createLiveFeed } from "./live/feed";
import { createMcpArea } from "./mcp/area";
import { registerMcp } from "./mcp/http";
import { createProposalsArea } from "./proposals/service";
import { registerProposals } from "./proposals/routes";

export interface Services {
  db: DatabaseConnection; files: FileSystem; spawn: ProcessAdapter; secrets: SecretBox;
  logger: Logger; now: () => Date; config: Config; fetch?: Fetch; events?: EventBus;
}
export function createAreas(services: Services, supervisor: Pick<NginxSupervisor, "reload" | "status">,
  engineOptions: Pick<EngineDependencies, "observation" | "verificationMs"> = {}) {
  const { db, files, logger, config, now } = services;
  const events = services.events ?? createEventBus({ db, now, logger });
  const settings = createSettingsStore(db, files, config.dataDir, now, services.secrets);
  const auth = createAuthArea({ ...services, events, now: () => now().getTime(), loginAnomalies: () => settings.read().notifications.loginAnomalies });
  const certs = createCertificatesArea({ ...services, dataDir: config.dataDir, legoBinary: config.legoBinary,
    reload: () => supervisor.reload(), usage: createCertificateUsage(db) });
  certs.scheduler.connectEvents(events);
  const engine = createConfigEngine({ db, paths: config, supervisor, files, processes: services.spawn,
    logger, audit: auth.audit, events, ...engineOptions });
  const hosts = createHostsServices({ db, engine, certificates: certs.lookup, audit: auth.audit, now });
  const security = createSecurityArea({ ...services, engine, settings, audit: auth.audit });
  engine.onApplied((trigger) => trigger.startsWith("streams.") ? security.streamBans.refresh() : Promise.resolve());
  const intel = createIntelArea({ ...services, security, engine, events });
  const notify = createNotifyArea({ ...services, settings, events });
  const health = createHealthArea({ db, events, logger, now });
  engine.onApplied(() => { health.sync(); return Promise.resolve(); });
  const updates = createUpdatesScheduler({ settings, events, audit: auth.audit, logger, now,
    onChange: settings.onChange, ipsEnabled: security.ips.enabled,
    operations: createUpdateOperations({ security, intel, engine, db, files, dataDir: config.dataDir, now, logger }) });
  const backup = createBackupService({ db, files, dataDir: config.dataDir, now, logger,
    cscli: createCscli({ paths: config, processes: services.spawn }) });
  const metrics = createMetricsArea({ db, logger, now });
  const accessLogs = createAccessLogReader({ files, dataDir: config.dataDir, logger, settings: () => settings.read().logs });
  const live = createLiveFeed({ db, logger, geoip: () => settings.read().security.geoip.enabled &&
    files.exists(join(config.dataDir, "geoip/dbip-country-lite.mmdb"), "file") });
  const proposals = createProposalsArea({ db, hosts, certificates: certs, settings, engine, security, audit: auth.audit, administrator: auth.administrator, now, logger });
  const mcp = createMcpArea({ hosts, certificates: certs, settings, engine, security, intel, notify, accessLogs, proposals, health, now, audit: auth.audit, logger });
  return { accessLogs, health, live, mcp, proposals, now, metrics, auth, certs, engine, hosts, settings, security, events, intel, notify, updates,
    backup, backupDependencies: { db, now, logger } };
}
export type Areas = ReturnType<typeof createAreas>;

const placeholder = defaultFileSystem.readText(assetPaths.placeholder);
const InventorySchema = z.array(z.object({ component: z.string(), version: z.string() }));

export function readInventory(path: string, files: FileSystem = defaultFileSystem) {
  try {
    const entries = InventorySchema.parse(JSON.parse(files.readText(path)) as unknown);
    const version = (component: string) => entries.find((item) => item.component === component)?.version ?? "unknown";
    return { nginx: version("nginx"), openssl: version("openssl"), bun: version("bun") };
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return undefined;
    throw error;
  }
}

export function createApp(options: { crowdsec?: () => CrowdsecHealth; nginx?: () => NginxStatus; inventory?: { nginx: string; openssl: string; bun: string };
  logger?: Logger; areas?: Areas; files?: FileSystem; uiDir?: string; restart?: () => void } = {}): Hono {
  const app = new Hono();
  const logger = options.logger ?? createLogger("http");
  const files = options.files ?? defaultFileSystem;
  app.use("*", requestLogger(logger));
  app.use("*", async (c, next) => {
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    await next();
  });
  app.get("/healthz", (c) => c.json(HealthzSchema.parse({ status: "ok", version: APP_VERSION, uptimeSeconds: process.uptime(),
    ...(options.crowdsec ? { crowdsec: options.crowdsec() } : {}),
    nginx: options.nginx?.() ?? { running: false, pid: null, restarts: 0 }, ...(options.inventory ? { inventory: options.inventory } : {}) })));

  app.use("/api/*", async (c, next) => {
    c.header("Cache-Control", "no-store");
    await next();
    if (c.res.status >= 400) {
      const result = ApiErrorSchema.safeParse(await c.res.clone().json());
      if (result.success && result.data.error.code === ApiErrorCode.Internal) {
        c.res = c.json(ApiErrorSchema.parse({ error: { code: "internal", message: "Internal error", details: { requestId: c.get("requestId") } } }), 500);
      } else if (result.success && result.data.error.code === ApiErrorCode.Validation && Array.isArray(result.data.error.details)) {
        const details = result.data.error.details.slice(0, 100).map((issue) => {
          const parsed = z.object({ code: z.string().optional(), path: z.array(z.union([z.string().max(100), z.number()])).optional() }).safeParse(issue);
          return { code: parsed.success ? parsed.data.code ?? "custom" : "custom", path: parsed.success ? parsed.data.path ?? [] : [], message: "Invalid value" };
        });
        c.res = c.json(ApiErrorSchema.parse({ error: { code: "validation", message: "Invalid request", details } }), 400);
      }
    }
  });

  if (options.areas) {
    const { auth, certs, engine, hosts, settings, security } = options.areas;
    auth.registerRoutes(app);
    app.use("/api/v1/*", async (c, next) => {
      const parts = c.req.path.split("/").slice(3);
      const [collection, resourceId, operation] = parts;
      const matches = (collection === "certificates" || collection === "dns-credentials") && parts.length <= 3 &&
        (resourceId === undefined || /^[1-9][0-9]*$/.test(resourceId)) && (operation === undefined || operation === "renew" || operation === "test");
      await next();
      if (!matches || !["POST", "PATCH", "DELETE"].includes(c.req.method) || c.res.status >= 400) return;
      const response: unknown = c.res.status === 204 ? null : await c.res.clone().json();
      const metadata = z.object({ item: z.object({ id: z.number().int().positive() }).nullable().optional(), id: z.number().int().positive().optional() }).nullable().parse(response);
      const id = metadata?.item?.id ?? metadata?.id ?? (resourceId ? Number(resourceId) : undefined);
      auth.audit.record({ actor: c.get("principal"), action: `${collection}.${operation ?? c.req.method.toLowerCase()}`,
        objectType: collection ?? "certificate", ...(id === undefined ? {} : { objectId: id }), summary: "Certificate area operation completed",
        diff: { operation: operation ?? c.req.method.toLowerCase() }, ...requestMeta(c as Parameters<typeof requestMeta>[0]) });
    });
    const backupApi = new Hono();
    registerBackup(backupApi, options.areas.backup, { ...options.areas.backupDependencies, audit: auth.audit,
      ...(options.restart ? { restart: options.restart } : {}) }, auth.requireAuth);
    app.route("/api/v1", backupApi);
    certs.registerRoutes(app, auth.requireAuth);
    const api = new Hono();
    registerNginx(api, { engine }, async (c, next) => {
      await auth.requireAuth("viewer")(c, async () => {});
      if (c.req.method === "POST") await noBody(c);
      else if (c.req.path.endsWith("/generations")) query(c, z.object({ page: z.string().optional(), perPage: z.string().optional() }).strict());
      else await noBody(c);
      await next();
    });
    registerHosts(api, hosts, auth.requireAuth);
    registerSettings(api, { store: settings, engine, audit: auth.audit, followups: security.settingsFollowups }, auth.requireAuth);
    registerSecurity(api, security, { engine, audit: auth.audit, live: options.areas.live, events: options.areas.events }, auth.requireAuth);
    registerNotifications(api, options.areas.notify, { audit: auth.audit }, auth.requireAuth);
    registerUpdates(api, options.areas.intel, { audit: auth.audit }, auth.requireAuth);
    registerAccessLogs(api, options.areas.accessLogs, auth.requireAuth);
    registerMetrics(api, options.areas.metrics, auth.requireAuth);
    registerHealth(api, options.areas.health, auth.requireAuth);
    registerProposals(api, options.areas.proposals, auth.requireAuth);
    app.route("/api/v1", api);
    registerMcp(app, options.areas.mcp, auth.authenticateMcp, options.areas.now);
  }
  app.onError((error, c) => {
    if (error instanceof AuthError || error instanceof ApiError) return c.json(ApiErrorSchema.parse({ error: {
      code: error.code, message: error.message, ...(error.details === undefined ? {} : { details: error.details }) } }), error.status);
    if (error instanceof z.ZodError) return c.json(ApiErrorSchema.parse({ error: { code: "validation", message: "Invalid request", details: validationIssues(error) } }), 400);
    const requestId = c.get("requestId");
    logger.error("Request failed", { requestId });
    return c.json(ApiErrorSchema.parse({ error: { code: "internal", message: "Internal error", details: { requestId } } }), 500);
  });
  app.all("/api/*", (c) => c.json(ApiErrorSchema.parse({ error: { code: "not_found", message: "API route not found" } }), 404));
  app.all("/api", (c) => c.json(ApiErrorSchema.parse({ error: { code: "not_found", message: "API route not found" } }), 404));

  const uiDir = options.uiDir ?? "/usr/share/npc/admin";
  const hasUi = files.exists(uiDir, "directory");
  let warned = false;
  const mime = new Map([[".html", "text/html; charset=utf-8"], [".js", "text/javascript; charset=utf-8"], [".css", "text/css; charset=utf-8"],
    [".svg", "image/svg+xml"], [".png", "image/png"], [".ico", "image/x-icon"], [".woff2", "font/woff2"], [".json", "application/json"]]);
  app.get("*", (c) => {
    c.header("Cache-Control", "no-store");
    if (!hasUi) {
      c.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'");
      return c.html(placeholder);
    }
    let path: string;
    try { path = decodeURIComponent(c.req.path); }
    catch { throw new ApiError(400, "validation", "Invalid asset path"); }
    if (path.includes("\\") || path.includes("%") || path.includes("\0") || path.split("/").some((part) => part === ".." || part === ".")) throw new ApiError(400, "validation", "Invalid asset path");
    const nonce = randomBytes(16).toString("base64");
    let target = join(uiDir, path === "/" ? "index.html" : path.slice(1));
    if (!files.exists(target)) {
      if (extname(path) || !/text\/html|\*\/\*/i.test(c.req.header("Accept") ?? "text/html")) throw new ApiError(404, "not_found", "Asset not found");
      target = join(uiDir, "index.html");
    }
    let content = files.readFile(target);
    const index = target === join(uiDir, "index.html");
    let style = `'self' 'nonce-${nonce}'`;
    if (index) {
      const language = options.areas?.settings.read().general.language;
      const page = content.toString("utf8");
      const html = language ? page.replace(/<meta name="npc-language" content="[^"]*">/, `<meta name="npc-language" content="${language}">`) : page;
      if (html.includes("__NPC_CSP_NONCE__")) content = Buffer.from(html.replaceAll("__NPC_CSP_NONCE__", nonce));
      else {
        style = "'self' 'unsafe-inline'";
        if (!warned) { logger.warn("UI index has no CSP nonce placeholder; allowing inline styles"); warned = true; }
      }
    } else if (/[.-][A-Za-z0-9_-]{8,}\.[a-z0-9]+$/i.test(path)) c.header("Cache-Control", "public, max-age=31536000, immutable");
    c.header("Content-Security-Policy", `default-src 'self'; script-src 'self'; style-src ${style}; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`);
    c.header("Content-Type", mime.get(extname(target)) ?? "application/octet-stream");
    return c.body(new Uint8Array(content));
  });
  return app;
}
