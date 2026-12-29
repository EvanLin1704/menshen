import { AdvisoryIdSchema, AdvisoryQuerySchema, AdvisoryUpdateSchema, CheckRequestSchema, IntelSourcesSchema, ReleaseQuerySchema, z } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { AuditService, AuthGuard } from "../auth";
import { requestMeta } from "../auth";
import { ApiError, jsonBody } from "../hosts/http";
import type { IntelArea } from "./area";

function parse<T extends z.ZodType>(schema: T, value: unknown): z.output<T> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new ApiError(422, "validation", "Invalid updates request");
  return parsed.data;
}
function query<T extends z.ZodType>(c: Context, schema: T): z.output<T> {
  const entries = [...new URL(c.req.url).searchParams];
  if (new Set(entries.map(([key]) => key)).size !== entries.length) throw new ApiError(422, "validation", "Duplicate query parameter");
  return parse(schema, Object.fromEntries(entries));
}
async function body(c: Context): Promise<unknown> { query(c, z.strictObject({})); return jsonBody(c, 16384); }
async function empty(c: Context) {
  query(c, z.strictObject({}));
  if (c.req.raw.body) { await c.req.raw.body.cancel(); throw new ApiError(422, "validation", "Unexpected request body"); }
}
export function registerUpdates(api: Hono, area: IntelArea, deps: { audit: AuditService }, guard: AuthGuard): void {
  area.scheduler.start();
  const authorize = async (c: Context) => { await guard("admin")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {}); };
  const audit = (c: Context, action: string, diff: Record<string, unknown>) => deps.audit.record({ actor: c.get("principal"), action,
    objectType: "updates", summary: "Update intelligence operation completed", diff, ...requestMeta(c) });
  api.get("/updates/inventory", guard("viewer"), async (c) => { await empty(c); return c.json(await area.inventory()); });
  api.get("/updates/releases", guard("viewer"), (c) => { const input = query(c, ReleaseQuerySchema.strict()); area.refresh(); return c.json(area.store.releases(input)); });
  api.get("/updates/advisories", guard("viewer"), (c) => { const input = query(c, AdvisoryQuerySchema.strict()); area.refresh(); return c.json(area.store.advisories(input)); });
  api.get("/updates/sources", guard("viewer"), async (c) => {
    await empty(c); if (!area.scheduler.running) area.scheduler.definitions();
    return c.json(IntelSourcesSchema.parse({ items: area.store.sources(), running: area.scheduler.running }));
  });
  api.patch("/updates/advisories/:id", guard("admin"), async (c) => {
    const id = parse(AdvisoryIdSchema, c.req.param("id")); const patch = parse(AdvisoryUpdateSchema, await body(c));
    await authorize(c);
    const item = area.store.transaction(() => { const item = area.store.updateAdvisory(id, patch); audit(c, "updates.advisory.update", { id, status: item.status, ignoredUntil: item.ignoredUntil }); return item; });
    return c.json(item);
  });
  api.post("/updates/check", guard("admin"), async (c) => {
    const input = parse(CheckRequestSchema, await body(c)); await authorize(c);
    const result = await area.scheduler.check(input.source);
    audit(c, "updates.check", { source: input.source ?? "all", results: result.results.map((row) => ({ name: row.name, status: row.status })) });
    return c.json(result);
  });
}
