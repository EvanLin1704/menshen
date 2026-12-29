import { WafExclusionSchema, z } from "@npc/shared";
import type { WafExclusionInput } from "@npc/shared";
import { camelRow } from "../nginx/model";

export function exclusionValue(item: WafExclusionInput): string {
  return item.kind === "target" ? JSON.stringify({ ruleId: item.ruleId, target: item.target }) : item.value;
}
export function exclusionRow(row: Record<string, unknown>) {
  const { value, ...fields } = camelRow(row);
  if (fields.kind !== "target") return WafExclusionSchema.parse({ ...fields, value });
  const target = z.strictObject({ ruleId: z.unknown(), target: z.unknown() }).parse(JSON.parse(z.string().parse(value)) as unknown);
  return WafExclusionSchema.parse({ ...fields, ...target });
}
