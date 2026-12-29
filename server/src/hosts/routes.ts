import { IdParamsSchema, PageQuerySchema, z, pageSchema, mutationResponseSchema, DeleteMutationResponseSchema,
  ProxyHostSchema, RedirectionHostSchema, DeadHostSchema, StreamSchema, AccessListSchema } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { AuthGuard } from "../auth";
import { noBody, query, requestMeta } from "../auth";
import { jsonBody } from "./http";
import type { HostsServices, MutationContext } from "./service";

export function registerHosts(app: Hono, services: HostsServices, guard: AuthGuard): void {
  function register<T extends { id: number; ownerUserId: number; createdAt: string; updatedAt: string }>(path: string,
    schema: z.ZodType<T>, service: {
      get(id: number, actor: MutationContext["actor"]): T;
      list(query: z.infer<typeof PageQuerySchema>, actor: MutationContext["actor"]): unknown;
      save(input: unknown, ctx: MutationContext, id?: number): Promise<unknown>;
      remove(id: number, ctx: MutationContext): Promise<unknown>;
      setEnabled(id: number, enabled: boolean, ctx: MutationContext): Promise<unknown>;
    }, enabled = true) {
    const params = (c: Context) => IdParamsSchema.parse(c.req.param()).id;
    const context = (c: Context): MutationContext => ({ actor: c.get("principal"), ...requestMeta(c), reauthorize: async () => {
      await guard("operator")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {}); return c.get("principal");
    } });
    const mutation = mutationResponseSchema(schema);
    app.get(path, guard("viewer"), (c) => c.json(pageSchema(schema).parse(service.list(query(c, PageQuerySchema), c.get("principal")))));
    app.get(`${path}/:id`, guard("viewer"), async (c) => { await noBody(c); return c.json(schema.parse(service.get(params(c), c.get("principal")))); });
    app.post(path, guard("operator"), async (c) => c.json(mutation.parse(await service.save(await jsonBody(c), context(c))), 201));
    app.patch(`${path}/:id`, guard("operator"), async (c) => c.json(mutation.parse(await service.save(await jsonBody(c), context(c), params(c)))));
    app.delete(`${path}/:id`, guard("operator"), async (c) => { await noBody(c); return c.json(DeleteMutationResponseSchema.parse(await service.remove(params(c), context(c)))); });
    if (enabled) for (const action of ["enable", "disable"]) app.post(`${path}/:id/${action}`, guard("operator"), async (c) => {
      await noBody(c); return c.json(mutation.parse(await service.setEnabled(params(c), action === "enable", context(c))));
    });
  }
  register("/proxy-hosts", ProxyHostSchema, services.proxy);
  register("/redirection-hosts", RedirectionHostSchema, services.redirection);
  register("/dead-hosts", DeadHostSchema, services.dead);
  register("/streams", StreamSchema, services.streams);
  register("/access-lists", AccessListSchema, services.accessLists, false);
}
