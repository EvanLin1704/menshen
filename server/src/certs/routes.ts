import { Hono } from "hono";
import type { Context, MiddlewareHandler } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z, ApiErrorSchema, ApiErrorCode, IdParamsSchema, PageQuerySchema, CertificateRequestSchema,
  CertificateUpdateSchema, CertificateSchema, CertificatePageSchema, CertificateMutationResponseSchema,
  DeleteMutationResponseSchema, DnsCredentialInputSchema, DnsCredentialSchema, DnsCredentialPageSchema,
  DnsCredentialTestResultSchema, CertificateDownloadSchema } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import type { ProcessAdapter } from "../adapters/spawn";
import type { SecretBox } from "../adapters/secrets";
import type { Logger } from "../adapters/logger";
import type { ServerAdapter } from "../adapters/serve";
import { createAcmeSettings } from "./settings";
import { createCertificateStore } from "./store";
import { createDnsCredentials } from "./dns";
import { createLegoRunner } from "./lego";
import { createCertificateService } from "./service";
import { createRenewalScheduler } from "./scheduler";
import { PrincipalSchema, CertificateError } from "./types";
import type { Principal } from "./types";
import type { CertificateUsage } from "./types";

export type CertificateGuard = (min: "viewer" | "operator" | "admin") => MiddlewareHandler;
export interface CertificatesDependencies {
  db: DatabaseConnection; files: FileSystem; spawn: ProcessAdapter; secrets: SecretBox; logger: Logger;
  now: () => Date; legoBinary: string; dataDir: string; reload: () => Promise<boolean | void>; usage?: CertificateUsage;
  serve?: ServerAdapter; cloudflareFetch?: typeof fetch;
}
type RouteDependencies = {
  service: ReturnType<typeof createCertificateService>; dns: ReturnType<typeof createDnsCredentials>;
  scheduler: ReturnType<typeof createRenewalScheduler>; logger: Logger;
};
const unchanged = { generationId: null, status: "unchanged" as const };
const principal = (c: Context) => {
  const value: unknown = c.get("principal");
  if (!value) throw new CertificateError("unauthenticated", "Authentication is required");
  return PrincipalSchema.parse(value);
};
const id = (c: Context) => IdParamsSchema.parse(c.req.param()).id;
async function body(c: Context): Promise<unknown> {
  if (c.req.header("Content-Type")?.split(";")[0]?.trim() !== "application/json") {
    throw new CertificateError("validation", "Use application/json");
  }
  try { return await c.req.json<unknown>(); }
  catch { throw new CertificateError("validation", "Invalid JSON body"); }
}
async function noBody(c: Context) {
  if (await c.req.text() !== "") throw new CertificateError("validation", "This operation accepts no body");
}
function handler(deps: RouteDependencies, operation: (c: Context) => Response | Promise<Response>): MiddlewareHandler {
  return async (c) => {
    try { return await operation(c); }
    catch (error) {
      const known = error instanceof CertificateError;
      const invalid = error instanceof z.ZodError;
      const code = known ? error.code : invalid ? ApiErrorCode.Validation : ApiErrorCode.Internal;
      const status = code === "validation" ? 400 : code === "not_found" ? 404 : code === "forbidden" ? 403 : code === "conflict" ? 409 : code === "unauthenticated" ? 401 : 500;
      if (!known && !invalid) deps.logger.error("Certificate API operation failed");
      return c.json(ApiErrorSchema.parse({ error: { code, message: known ? error.message.slice(0, 4096) : invalid ? "Invalid request" : "Certificate operation failed",
        ...(invalid ? { details: error.issues.slice(0, 100).map((issue) => ({ code: issue.code, path: issue.path.map(String), message: issue.message.slice(0, 1024) })) } : {}) } }), status);
    }
  };
}

export function registerCertificates(app: Hono, deps: RouteDependencies, guard: CertificateGuard): void {
  const api = new Hono();
  api.use("*", bodyLimit({ maxSize: 200_000, onError: (c) => c.json(ApiErrorSchema.parse({ error: { code: "validation", message: "Request body is too large" } }), 400) }));
  const wrap = (operation: (c: Context) => Response | Promise<Response>) => handler(deps, operation);
  api.get("/certificates", guard("viewer"), wrap((c) => c.json(CertificatePageSchema.parse(deps.service.list(PageQuerySchema.parse(c.req.query()), principal(c))))));
  api.post("/certificates", guard("operator"), wrap(async (c) => {
    const item = await deps.service.request(CertificateRequestSchema.parse(await body(c)), principal(c));
    return c.json(CertificateMutationResponseSchema.parse({ item, apply: unchanged }), 201);
  }));
  api.get("/certificates/:id", guard("viewer"), wrap((c) => c.json(CertificateSchema.parse(deps.service.get(id(c), principal(c))))));
  api.patch("/certificates/:id", guard("operator"), wrap(async (c) => c.json(CertificateMutationResponseSchema.parse({
    item: await deps.service.update(id(c), CertificateUpdateSchema.parse(await body(c)), principal(c)), apply: unchanged,
  }))));
  api.delete("/certificates/:id", guard("operator"), wrap(async (c) => {
    await noBody(c); await deps.service.remove(id(c), principal(c));
    return c.json(DeleteMutationResponseSchema.parse({ item: null, apply: unchanged }));
  }));
  api.post("/certificates/:id/renew", guard("operator"), wrap(async (c) => {
    await noBody(c);
    const item = await deps.scheduler.renew(id(c), principal(c));
    const apply = item.lastError === "Certificate installed but nginx reload failed"
      ? { generationId: null, status: "failed", error: item.lastError }
      : item.status === "issued" ? { generationId: null, status: "applied" } : unchanged;
    return c.json(CertificateMutationResponseSchema.parse({ item, apply }));
  }));
  api.get("/certificates/:id/certificate.pem", guard("viewer"), wrap((c) => {
    c.header("Content-Type", "application/x-pem-file");
    c.header("Content-Disposition", 'attachment; filename="certificate.pem"');
    return c.body(CertificateDownloadSchema.parse(deps.service.download(id(c), principal(c))));
  }));
  api.get("/dns-credentials", guard("viewer"), wrap((c) => c.json(DnsCredentialPageSchema.parse(deps.dns.list(PageQuerySchema.parse(c.req.query()), principal(c))))));
  api.post("/dns-credentials", guard("operator"), wrap(async (c) => c.json(DnsCredentialSchema.parse(deps.dns.create(DnsCredentialInputSchema.parse(await body(c)), principal(c))), 201)));
  api.patch("/dns-credentials/:id", guard("operator"), wrap(async (c) => c.json(DnsCredentialSchema.parse(deps.dns.update(id(c), DnsCredentialInputSchema.parse(await body(c)), principal(c))))));
  api.delete("/dns-credentials/:id", guard("operator"), wrap(async (c) => {
    await noBody(c); deps.dns.remove(id(c), principal(c)); return c.body(null, 204);
  }));
  api.post("/dns-credentials/:id/test", guard("operator"), wrap(async (c) => {
    await noBody(c); return c.json(DnsCredentialTestResultSchema.parse(await deps.dns.test(id(c), principal(c))));
  }));
  app.route("/api/v1", api);
}

export function createCertificatesArea(deps: CertificatesDependencies) {
  const settings = createAcmeSettings(deps.db, deps.files, deps.dataDir, deps.now);
  const store = createCertificateStore(deps.files, deps.dataDir);
  const dns = createDnsCredentials(deps.db, deps.secrets, deps.now);
  const runLego = createLegoRunner(deps);
  const service = createCertificateService({ ...deps, settings, store, dns, runLego });
  const scheduler = createRenewalScheduler({ service, reload: deps.reload, logger: deps.logger, now: deps.now });
  return { registerRoutes: (app: Hono, guard: CertificateGuard) => registerCertificates(app, { service, dns, scheduler, logger: deps.logger }, guard),
    lookup: service.lookup, list: (query: unknown, principal: Principal) => service.list(query, principal), service, dns, scheduler };
}
