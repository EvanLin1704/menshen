import { AlertQuerySchema, AllowlistEntryInputSchema, AllowlistEntryParamsSchema, AllowlistParamsSchema,
  DecisionCreateSchema, DecisionQuerySchema, DecisionUnbanSchema, DeleteMutationResponseSchema, GeoipMutationResponseSchema,
  IdParamsSchema, IpsSwitchSchema, TrustedProxiesMutationResponseSchema, WafExclusionInputSchema, WafExclusionMutationResponseSchema,
  WafExclusionParamsSchema } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { AuthGuard, AuditService } from "../auth";
import { noBody, query, requestMeta } from "../auth";
import { ApiError, engineActor, jsonBody } from "../hosts/http";
import type { MutationContext } from "../hosts/service";
import type { ConfigEngine } from "../nginx/engine";
import type { SecurityArea } from "./area";
import { exclusive } from "./common";
import { registerLive } from "../live/routes";
import type { LiveFeed } from "../live/feed";
import type { EventBus } from "../events/bus";
import { dataUpdateEvent } from "../updates/scheduler";

export function registerSecurity(app: Hono, area: SecurityArea, deps: { audit: AuditService; engine: ConfigEngine; live?: LiveFeed; events?: Pick<EventBus, "emit"> }, guard: AuthGuard): void {
  const audit = (c: Context, action: string, diff: unknown, objectId?: number) => deps.audit.record({ actor: c.get("principal"), action,
    objectType: "security", ...(objectId === undefined ? {} : { objectId }), summary: "Security operation completed", diff, ...requestMeta(c) });
  const authorize = async (c: Context) => { await guard("admin")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {}); };
  const id = (c: Context) => IdParamsSchema.parse(c.req.param()).id;
  const listBody = (c: Context) => { if (c.req.raw.body) throw new ApiError(400, "validation", "Unexpected request body"); };
  const read = (path: string, operation: () => unknown) => app.get(`/security/${path}`, guard("viewer"), async (c) => {
    await noBody(c); return c.json(await operation());
  });
  read("status", () => area.status());
  read("allowlists", () => area.allowlists.list());
  read("hub", () => area.hub.status());
  read("appsec-rules", () => area.rules.list());
  read("waf/catalogue", () => area.catalogue.read());
  read("geoip", () => area.geoip.status());
  read("ips", () => area.ips.status());
  read("trusted-proxies", () => area.trustedProxies.status());
  if (deps.live) registerLive(app, deps.live, guard);
  app.get("/security/decisions", guard("viewer"), async (c) => {
    listBody(c); return c.json(await area.decisions.list(query(c, DecisionQuerySchema)));
  });
  app.get("/security/alerts", guard("viewer"), async (c) => {
    listBody(c); return c.json(await area.alerts.list(query(c, AlertQuerySchema)));
  });
  app.post("/security/decisions", guard("admin"), async (c) => {
    const input = DecisionCreateSchema.parse(await jsonBody(c, 16384)); await authorize(c);
    const item = await area.decisions.create(input);
    audit(c, "security.decisions.create", item, item.id); return c.json(item, 201);
  });
  app.delete("/security/decisions/:id", guard("admin"), async (c) => {
    await noBody(c); const decisionId = id(c); await authorize(c); await area.decisions.remove(decisionId);
    audit(c, "security.decisions.delete", { id: decisionId }, decisionId); return c.body(null, 204);
  });
  app.post("/security/decisions/unban", guard("admin"), async (c) => {
    const input = DecisionUnbanSchema.parse(await jsonBody(c, 16384)); await authorize(c);
    await area.decisions.unban(input);
    audit(c, "security.decisions.unban", input); return c.body(null, 204);
  });
  app.post("/security/allowlists/:name/entries", guard("admin"), async (c) => {
    const { name } = AllowlistParamsSchema.parse(c.req.param());
    const input = AllowlistEntryInputSchema.parse(await jsonBody(c, 16384)); await authorize(c);
    const item = await area.allowlists.create(name, input);
    audit(c, "security.allowlists.entries.create", { name, item }); return c.json(item, 201);
  });
  app.delete("/security/allowlists/:name/entries/:value", guard("admin"), async (c) => {
    await noBody(c);
    const input = AllowlistEntryParamsSchema.parse(c.req.param()); await authorize(c);
    await area.allowlists.remove(input.name, input.value);
    audit(c, "security.allowlists.entries.delete", input); return c.body(null, 204);
  });
  for (const action of ["update", "upgrade"] as const) app.post(`/security/hub/${action}`, guard("admin"), async (c) => {
    await noBody(c); await authorize(c); const result = await area.hub.operate(action === "upgrade");
    audit(c, `security.hub.${action}`, result); return c.json(result);
  });
  const geoip = exclusive(async (c: Context) => {
    const item = await area.geoip.update(() => authorize(c));
    const apply = await deps.engine.apply("security.geoip.update", engineActor(c.get("principal")));
    audit(c, "security.geoip.update", { item, apply }); return c.json(GeoipMutationResponseSchema.parse({ item, apply }));
  });
  const proxies = exclusive(async (c: Context) => {
    const item = await area.trustedProxies.refresh(() => authorize(c));
    const apply = await deps.engine.apply("security.trusted-proxies.refresh", engineActor(c.get("principal")));
    audit(c, "security.trusted-proxies.refresh", { item, apply }); return c.json(TrustedProxiesMutationResponseSchema.parse({ item, apply }));
  });
  app.post("/security/geoip/update", guard("admin"), async (c) => { await noBody(c); await authorize(c); return geoip(c); });
  app.patch("/security/ips", guard("admin"), async (c) => {
    const input = IpsSwitchSchema.parse(await jsonBody(c, 16384)); await authorize(c);
    if (input.enabled !== area.ips.enabled()) { area.ips.set(input.enabled); audit(c, "security.ips.update", input); }
    return c.json(await area.ips.status());
  });
  app.post("/security/ips/rules/update", guard("admin"), async (c) => {
    await noBody(c); await authorize(c);
    const result = await area.ips.update({ beforeActivate: () => authorize(c) });
    audit(c, "security.ips.rules.update", result);
    if (result.outcome !== "unchanged") deps.events?.emit(dataUpdateEvent("ips", result));
    return c.json(result);
  });
  app.post("/security/trusted-proxies/refresh", guard("admin"), async (c) => { await noBody(c); await authorize(c); return proxies(c); });
  const context = (c: Context): MutationContext => ({ actor: c.get("principal"), ...requestMeta(c), reauthorize: async () => {
    await guard("operator")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {}); return c.get("principal");
  } });
  app.get("/proxy-hosts/:id/waf-exclusions", guard("viewer"), async (c) => { await noBody(c); return c.json(area.exclusions.list(id(c))); });
  app.post("/proxy-hosts/:id/waf-exclusions", guard("operator"), async (c) => {
    const hostId = id(c); const input = WafExclusionInputSchema.parse(await jsonBody(c, 16384));
    return c.json(WafExclusionMutationResponseSchema.parse(await area.exclusions.create(hostId, input, context(c))), 201);
  });
  app.delete("/proxy-hosts/:hostId/waf-exclusions/:id", guard("operator"), async (c) => {
    await noBody(c); const params = WafExclusionParamsSchema.parse(c.req.param());
    return c.json(DeleteMutationResponseSchema.parse(await area.exclusions.remove(params.hostId, params.id, context(c))));
  });
}
