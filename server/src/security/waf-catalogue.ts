import { WafCatalogueSchema, WafCategoryKeySchema } from "@npc/shared";
import type { WafCatalogue } from "@npc/shared";
import type { createCrsCatalogue } from "../crowdsec/crs-catalogue";
import type { createAlerts } from "./alerts";
import type { createAppsecRules } from "./appsecRules";

export function createWafCatalogue(deps: { crs: ReturnType<typeof createCrsCatalogue>; alerts: ReturnType<typeof createAlerts>;
  rules: ReturnType<typeof createAppsecRules>; paranoiaLevel: () => number; now: () => Date }) {
  return { async read(): Promise<WafCatalogue> {
    const at = deps.now(), crs = deps.crs.read();
    const [rules, alerts] = await Promise.all([deps.rules.list(), deps.alerts.window({ page: 1, perPage: 100,
      from: new Date(at.getTime() - 86400000).toISOString(), to: at.toISOString() })]);
    const categories = WafCategoryKeySchema.options.map((key) => ({ key, rules: { pl1: 0, pl2: 0, pl3: 0, pl4: 0 }, hits24h: 0 }));
    const byCategory = new Map(categories.map((category) => [category.key, category]));
    const byId = new Map(crs.rules.map((rule) => [rule.id, rule]));
    for (const rule of crs.rules) {
      const counts = byCategory.get(rule.category)!.rules;
      switch (rule.paranoia) { case 1: counts.pl1++; break; case 2: counts.pl2++; break; case 3: counts.pl3++; break; case 4: counts.pl4++; break; }
    }
    const hits = new Map<string, number>();
    for (const alert of alerts.items) {
      const categoriesHit = new Set<string>();
      for (const name of new Set(alert.appsec?.matchedRules ?? [])) {
        hits.set(name, (hits.get(name) ?? 0) + 1);
        const match = /^(?:native_rule|native):([1-9][0-9]{0,6})$/.exec(name);
        const category = match ? byId.get(match[1]!)?.category : undefined;
        if (category && !categoriesHit.has(category)) { byCategory.get(category)!.hits24h++; categoriesHit.add(category); }
      }
    }
    const detail = (rule: (typeof rules)[number]) => ({ name: rule.name, description: rule.description, hits24h: hits.get(rule.name) ?? 0 });
    return WafCatalogueSchema.parse({ crsVersion: crs.crsVersion, paranoiaLevel: deps.paranoiaLevel(), categories,
      virtualPatches: rules.filter((rule) => rule.name.startsWith("crowdsecurity/vpatch-")).map((rule) => ({ ...detail(rule),
        cves: [...new Set((`${rule.name} ${rule.tags.join(" ")} ${rule.description}`.toUpperCase().match(/\bCVE-\d{4}-\d{4,7}\b/g) ?? []))].sort().slice(0, 20) })),
      genericRules: rules.filter((rule) => rule.name.startsWith("crowdsecurity/generic-")).map(detail),
      hitsTruncated: alerts.truncated, generatedAt: at.toISOString() });
  } };
}
