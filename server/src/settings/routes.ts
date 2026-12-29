import { SettingsSchema, SettingsPatchSchema, SettingsMutationResponseSchema } from "@npc/shared";
import type { Settings, SettingsPatch } from "@npc/shared";
import type { Hono } from "hono";
import type { AuthGuard, AuditService, Principal } from "../auth";
import { noBody, requestMeta } from "../auth";
import type { ConfigEngine } from "../nginx/engine";
import { engineActor, jsonBody } from "../hosts/http";
import type { createSettingsStore } from "./service";
import type { createSettingsFollowups } from "./followups";

export function settingsAudit(audit: AuditService, input: SettingsPatch, actor: Principal, meta: { ip?: string; requestId?: string }) {
  return (before: Settings, after: Settings, outcome?: string) => {
    audit.record({ actor, action: "settings.update", objectType: "settings", summary: "Settings updated",
      diff: { before, after }, ...meta });
    if (input.logs) audit.record({ actor, action: "logs.settings.update", objectType: "settings", summary: "Access log settings updated",
      diff: { before: before.logs, after: after.logs }, ...meta });
    if (input.security) audit.record({ actor, action: "security.settings.update", objectType: "settings", summary: "Security settings updated",
      diff: { before: before.security, after: after.security, ...(outcome ? { outcome } : {}) }, ...meta });
  };
}

export function registerSettings(app: Hono, deps: { store: ReturnType<typeof createSettingsStore>; engine: ConfigEngine; audit: AuditService;
  followups?: ReturnType<typeof createSettingsFollowups> }, guard: AuthGuard): void {
  app.get("/settings", guard("viewer"), async (c) => { await noBody(c); return c.json(SettingsSchema.parse(deps.store.read())); });
  app.patch("/settings", guard("admin"), async (c) => {
    const input = SettingsPatchSchema.parse(await jsonBody(c, 262144));
    await guard("admin")(c, async () => {});
    const actor = c.get("principal");
    const audit = settingsAudit(deps.audit, input, actor, requestMeta(c));
    if (deps.followups) return c.json(SettingsMutationResponseSchema.parse(await deps.followups(input, actor, audit,
      async () => { await guard("admin")(c, async () => {}); })));
    const { item, nginxChanged } = deps.store.patch(input, audit);
    const apply = nginxChanged ? await deps.engine.apply("settings.update", engineActor(actor)) : { generationId: null, status: "unchanged" as const };
    return c.json(SettingsMutationResponseSchema.parse({ item, apply }));
  });
}
