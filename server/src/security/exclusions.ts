import { ApplyResultSchema, IdSchema, WafExclusionInputSchema, WafExclusionSchema, WafExclusionsSchema, z } from "@npc/shared";
import type { WafExclusionInput } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { transaction } from "../auth";
import type { AuditService, Principal } from "../auth";
import type { MutationContext, WriteMeta } from "../hosts/service";
import { ApiError } from "../hosts/http";
import { exclusionRow, exclusionValue } from "../crowdsec/exclusions";
import type { CrowdsecArea } from "../crowdsec/area";

export function createExclusions(deps: { db: DatabaseConnection; audit: AuditService; now: () => Date; crowdsec: () => Pick<CrowdsecArea, "applyAppsec"> }) {
  const parent = (id: number) => {
    const row = deps.db.query("SELECT owner_user_id FROM proxy_hosts WHERE id = ?", [IdSchema.parse(id)])[0];
    if (!row) throw new ApiError(404, "not_found", "Proxy host not found");
    return z.object({ owner_user_id: IdSchema }).parse(row).owner_user_id;
  };
  const list = (id: number) => {
    parent(id);
    return WafExclusionsSchema.parse(deps.db.query("SELECT * FROM waf_exclusions WHERE proxy_host_id = ? ORDER BY id", [id]).map(exclusionRow));
  };
  const apply = async () => {
    try { await deps.crowdsec().applyAppsec(); return ApplyResultSchema.parse({ generationId: null, status: "applied" }); }
    catch { return ApplyResultSchema.parse({ generationId: null, status: "failed", error: "CrowdSec AppSec apply failed; inspect runtime health" }); }
  };
  const authorize = (id: number, actor: Principal) => {
    const owner = parent(id);
    if (actor.role === "viewer" || (actor.role !== "admin" && actor.userId !== owner) ||
      (actor.kind === "api_token" && !actor.tokenScopes?.includes("write"))) throw new ApiError(403, "forbidden", "Forbidden");
  };
  const record = (meta: WriteMeta, actor: Principal, action: "create" | "delete", item: unknown, id: number) => {
    deps.audit.record({ actor, action: `security.waf-exclusions.${action}`, objectType: "waf_exclusion", objectId: id,
      summary: `WAF exclusion ${action}`, diff: item, ...(meta.ip === undefined ? {} : { ip: meta.ip }),
      ...(meta.requestId === undefined ? {} : { requestId: meta.requestId }) });
  };
  const write = {
    create(hostId: number, data: z.output<typeof WafExclusionInputSchema>, actor: Principal, meta: WriteMeta) {
      authorize(hostId, actor);
      if (list(hostId).some((item) => item.kind === data.kind && exclusionValue(item) === exclusionValue(data))) throw new ApiError(409, "conflict", "Exclusion already exists");
      if (deps.db.query("SELECT id FROM waf_exclusions LIMIT 1000").length >= 1000) throw new ApiError(409, "conflict", "Exclusion limit reached");
      const row = deps.db.query("INSERT INTO waf_exclusions(proxy_host_id, kind, value, note, created_at) VALUES (?,?,?,?,?) RETURNING *",
        [hostId, data.kind, exclusionValue(data), data.note, deps.now().toISOString()])[0];
      const item = WafExclusionSchema.parse(exclusionRow(row ?? {}));
      record(meta, actor, "create", item, item.id); return item;
    },
    remove(hostId: number, id: number, actor: Principal, meta: WriteMeta) {
      authorize(hostId, actor);
      const item = list(hostId).find((item) => item.id === id);
      if (!item) throw new ApiError(404, "not_found", "Exclusion not found for this host");
      deps.db.execute("DELETE FROM waf_exclusions WHERE id = ? AND proxy_host_id = ?", [id, hostId]);
      record(meta, actor, "delete", item, id); return item;
    },
  };
  return { list, write, async create(hostId: number, input: WafExclusionInput, ctx: MutationContext) {
    const data = WafExclusionInputSchema.parse(input);
    const actor = await ctx.reauthorize();
    const item = transaction(deps.db, () => write.create(hostId, data, actor, ctx));
    return { item, apply: await apply() };
  }, async remove(hostId: number, id: number, ctx: MutationContext) {
    const actor = await ctx.reauthorize();
    transaction(deps.db, () => write.remove(hostId, id, actor, ctx));
    return { item: null, apply: await apply() };
  } };
}
