import { DeleteMutationResponseSchema, GenerationPageSchema, IdParamsSchema, NginxStatusSchema, PageQuerySchema, RenderedFilesSchema, z, TokenScopesSchema } from "@npc/shared";
import type { Context, Hono, MiddlewareHandler } from "hono";
import type { ConfigEngine } from "./engine";

const PrincipalSchema = z.object({
  kind: z.enum(["user", "api_token", "system"]), userId: z.number().int().positive().optional(),
  role: z.enum(["admin", "operator", "viewer"]), label: z.string(), tokenScopes: TokenScopesSchema.optional(),
});
function principalValue(context: Context): unknown { return context.get("principal"); }
export function registerNginx(app: Hono, deps: { engine: ConfigEngine }, guard: MiddlewareHandler): void {
  const authorize = (admin: boolean, write = false): MiddlewareHandler => async (context, next) => {
    const principal = PrincipalSchema.safeParse(principalValue(context));
    if (!principal.success) return context.json({ error: { code: "unauthenticated", message: "Authentication required" } }, 401);
    if ((admin && principal.data.role !== "admin") || (principal.data.kind === "api_token" && !principal.data.tokenScopes?.includes(write ? "write" : "read"))) {
      return context.json({ error: { code: "forbidden", message: "Insufficient permission" } }, 403);
    }
    await next();
  };
  app.get("/nginx/status", guard, authorize(false), (context) => context.json(NginxStatusSchema.parse(deps.engine.status())));
  app.get("/nginx/generations", guard, authorize(false), (context) => {
    const query = PageQuerySchema.safeParse(context.req.query());
    if (!query.success) return context.json({ error: { code: "validation", message: "Invalid pagination" } }, 400);
    const { page, perPage } = query.data;
    const all = deps.engine.listGenerations();
    return context.json(GenerationPageSchema.parse({ items: all.slice((page - 1) * perPage, page * perPage), page, perPage, total: all.length }));
  });
  app.get("/nginx/generations/:id/files", guard, authorize(true), (context) => {
    const params = IdParamsSchema.safeParse(context.req.param());
    if (!params.success) return context.json({ error: { code: "validation", message: "Invalid generation ID" } }, 400);
    const files = deps.engine.generationFiles(params.data.id);
    if (!files) return context.json({ error: { code: "not_found", message: "Generation files unavailable" } }, 404);
    return context.json(RenderedFilesSchema.parse({ files: [...files].map(([path, content]) => ({ path, content })) }));
  });
  app.post("/nginx/apply", guard, authorize(true, true), async (context) => {
    const actor = PrincipalSchema.parse(principalValue(context));
    const apply = await deps.engine.apply("manual", { kind: actor.kind, role: actor.role, label: actor.label,
      ...(actor.userId === undefined ? {} : { userId: actor.userId }),
      ...(actor.tokenScopes === undefined ? {} : { tokenScopes: actor.tokenScopes }) });
    return context.json(DeleteMutationResponseSchema.parse({ item: null, apply }));
  });
}
