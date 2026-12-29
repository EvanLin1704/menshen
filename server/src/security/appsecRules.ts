import { AppsecRulesSchema, RuleName } from "@npc/shared";
import type { AppsecRule } from "@npc/shared";
import type { Cscli } from "../crowdsec/cscli";

export function createAppsecRules(cscli: Cscli, now: () => Date) {
  let cached: { expires: number; items: AppsecRule[] } | undefined;
  let pending: Promise<AppsecRule[]> | undefined;
  return {
    invalidate() { cached = undefined; },
    async list() {
      if (cached && cached.expires > now().getTime()) return cached.items;
      pending ??= cscli.appsecRulesList().then((raw) => {
        const items = AppsecRulesSchema.parse((raw["appsec-rules"] ?? []).filter((row) => RuleName.safeParse(row.name).success).map((row) => ({ name: row.name,
          description: (row.description ?? "").slice(0, 4096), tags: (row.tags ?? []).map((tag) => tag.slice(0, 100)) })));
        cached = { items, expires: now().getTime() + 300000 }; return items;
      }).finally(() => { pending = undefined; });
      return pending;
    },
  };
}
