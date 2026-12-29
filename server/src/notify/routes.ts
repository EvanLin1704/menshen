import { ApiErrorSchema, ChannelInputSchema, ChannelPatchSchema, EventQuerySchema, IdParamsSchema, OutboxQuerySchema, z } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { AuthGuard, AuditService } from "../auth";
import { requestMeta } from "../auth";
import { ApiError, jsonBody } from "../hosts/http";
import type { NotifyArea } from "./area";
import { parse } from "./common";

function parameters<T extends z.ZodType>(c: Context, schema: T): z.output<T> {
  const entries = [...new URL(c.req.url).searchParams];
  if (entries.length !== new Set(entries.map(([key]) => key)).size) throw new ApiError(422, "validation", "Duplicate notification filter");
  return parse(schema, Object.fromEntries(entries));
}
const noQuery = (c: Context) => parameters(c, z.strictObject({}));
function noBody(c: Context) { if (c.req.raw.body) throw new ApiError(422, "validation", "Unexpected notification request body"); }
export function registerNotifications(api: Hono, area: NotifyArea, deps: { audit: AuditService }, guard: AuthGuard): void {
  api.use("/notifications/*", async (c, next) => {
    try { await next(); }
    catch (error) {
      if (!(error instanceof ApiError)) throw error;
      return c.json(ApiErrorSchema.parse({ error: { code: error.code, message: error.message } }), error.status);
    }
  });
  const audit = (c: Context, action: string, objectId: number, diff: object) => deps.audit.record({ actor: c.get("principal"), action,
    objectType: "notification", objectId, summary: "Notification operation completed", diff, ...requestMeta(c) });
  const id = (c: Context) => parse(IdParamsSchema, c.req.param()).id;
  const authorize = async (c: Context) => { await guard("admin")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {}); };
  const read = (path: string, operation: (c: Context) => unknown) => api.get(`/notifications/${path}`, guard("viewer"), (c) => {
    noBody(c); noQuery(c); return c.json(operation(c));
  });
  read("channels", () => area.channels.list());
  read("channels/:id", (c) => area.channels.get(id(c)));
  read("status", () => area.status());
  api.get("/notifications/events", guard("viewer"), (c) => {
    noBody(c); return c.json(area.events.list(parameters(c, EventQuerySchema.strict())));
  });
  api.get("/notifications/outbox", guard("viewer"), (c) => {
    noBody(c); return c.json(area.outbox.list(parameters(c, OutboxQuerySchema.strict())));
  });
  api.post("/notifications/channels", guard("admin"), async (c) => {
    noQuery(c); const input = parse(ChannelInputSchema, await jsonBody(c, 65536)); await authorize(c);
    return c.json(area.channels.create(input, (item) => audit(c, "notifications.channels.create", item.id, { id: item.id, kind: item.kind })), 201);
  });
  api.patch("/notifications/channels/:id", guard("admin"), async (c) => {
    noQuery(c); const channelId = id(c); const input = parse(ChannelPatchSchema, await jsonBody(c, 65536)); await authorize(c);
    return c.json(area.channels.patch(channelId, input, (item) => audit(c, "notifications.channels.update", item.id, { id: item.id, enabled: item.enabled })));
  });
  api.delete("/notifications/channels/:id", guard("admin"), async (c) => {
    noBody(c); noQuery(c); const channelId = id(c); await authorize(c);
    area.channels.remove(channelId, () => audit(c, "notifications.channels.delete", channelId, { id: channelId })); return c.body(null, 204);
  });
  api.post("/notifications/channels/:id/test", guard("admin"), async (c) => {
    noBody(c); noQuery(c); const channelId = id(c); await authorize(c);
    const result = await area.test(channelId); await authorize(c);
    audit(c, "notifications.channels.test", channelId, { id: channelId, ok: result.ok }); return c.json(result);
  });
  api.post("/notifications/outbox/:id/retry", guard("admin"), async (c) => {
    noBody(c); noQuery(c); const rowId = id(c); await authorize(c);
    return c.json(area.outbox.retry(rowId, (item) => audit(c, "notifications.outbox.retry", item.id, { id: item.id, channelId: item.channelId })));
  });
}
