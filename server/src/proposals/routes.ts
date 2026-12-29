import { ProposalPageSchema, ProposalParamsSchema, ProposalQuerySchema, ProposalSchema } from "@npc/shared";
import type { Hono } from "hono";
import { noBody, query, requestMeta } from "../auth";
import type { AuthGuard } from "../auth";
import type { ProposalsArea } from "./service";

export function registerProposals(app: Hono, area: ProposalsArea, guard: AuthGuard): void {
  app.get("/mcp/proposals", guard("admin"), (c) => c.json(ProposalPageSchema.parse(area.list(query(c, ProposalQuerySchema)))));
  app.get("/mcp/proposals/:id", guard("admin"), async (c) => {
    await noBody(c);
    return c.json(ProposalSchema.parse(area.get(ProposalParamsSchema.parse(c.req.param()).id)));
  });
  app.post("/mcp/proposals/:id/approve", guard("admin"), async (c) => {
    await noBody(c);
    await guard("admin")(c, async () => {});
    return c.json(ProposalSchema.parse(area.approve(ProposalParamsSchema.parse(c.req.param()).id, c.get("principal"), requestMeta(c))), 202);
  });
  app.post("/mcp/proposals/:id/reject", guard("admin"), async (c) => {
    await noBody(c);
    await guard("admin")(c, async () => {});
    return c.json(ProposalSchema.parse(area.reject(ProposalParamsSchema.parse(c.req.param()).id, c.get("principal"), requestMeta(c))));
  });
}
