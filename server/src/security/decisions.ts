import { DecisionCreateSchema, DecisionPageSchema, DecisionQuerySchema, DecisionSchema, DecisionUnbanSchema } from "@npc/shared";
import type { DecisionCreate, DecisionQuery, DecisionUnban } from "@npc/shared";
import type { Cscli, DecisionsRawFilters } from "../crowdsec/cscli";
import type { RawAlert } from "../crowdsec/alerts-csv";
import { durationMs } from "../crowdsec/decisions-csv";
import type { RawDecision } from "../crowdsec/decisions-csv";
import { ApiError } from "../hosts/http";
import { exclusive, page, timestamp } from "./common";
export { durationMs } from "../crowdsec/decisions-csv";

export function activeDecisionRows(rows: RawDecision[]): RawDecision[] {
  return [...new Map(rows.filter((row) => !row.simulated && ["ban", "captcha"].includes(row.type) &&
    ["ip", "range"].includes(row.scope.toLowerCase()) && durationMs(row.expiration) > 0).map((row) => [row.id, row])).values()];
}
export function createDecisions(cscli: Pick<Cscli, "decisionsRaw" | "alertsRaw" | "decisionsAdd" | "decisionsDelete" | "decisionsDeleteByValue">, now: () => Date,
  refreshStreamBans: () => Promise<void> = () => Promise.resolve()) {
  const join = (rows: RawDecision[], alerts: RawAlert[], time: number) => {
    const created = new Map(alerts.map((alert) => [alert.id, alert.createdAt]));
    return activeDecisionRows(rows).map((row) => DecisionSchema.parse({ id: row.id, value: row.value, type: row.type, origin: row.origin,
      reason: row.reason.replace(/\p{C}/gu, "").slice(0, 200),
      createdAt: timestamp(created.get(row.alertId) ?? new Date(time).toISOString()),
      expiresAt: new Date(time + durationMs(row.expiration)).toISOString() })).sort((a, b) => b.id - a.id);
  };
  const read = async (filters: DecisionsRawFilters = {}) => {
    const time = now().getTime();
    const [rows, bans, captchas] = await Promise.all([cscli.decisionsRaw(filters), cscli.alertsRaw({ type: "ban" }), cscli.alertsRaw({ type: "captcha" })]);
    return join(rows, [...bans, ...captchas], time);
  };
  const add = exclusive(async (data: DecisionCreate) => {
    const input = DecisionCreateSchema.parse(data);
    const before = new Set((await cscli.decisionsRaw({ value: input.value })).map((item) => item.id));
    await cscli.decisionsAdd(input);
    await refreshStreamBans();
    const after = activeDecisionRows(await cscli.decisionsRaw({ value: input.value })).sort((a, b) => b.id - a.id);
    const item = after.find((item) => !before.has(item.id) && item.value === input.value && item.type === input.type);
    if (!item) throw new Error("CrowdSec did not return the created decision");
    return join([item], await cscli.alertsRaw({ type: input.type }), now().getTime())[0]!;
  });
  return {
    all: () => read(),
    async list(input: DecisionQuery) {
      const query = DecisionQuerySchema.parse(input);
      return DecisionPageSchema.parse(page((await read({ value: query.value, type: query.type, origin: query.origin })).filter((item) =>
        (query.value === undefined || item.value === query.value) && (query.type === undefined || item.type === query.type) &&
        (query.origin === undefined || item.origin === query.origin)), query));
    },
    create: add,
    async remove(id: number) {
      if (!activeDecisionRows(await cscli.decisionsRaw()).some((item) => item.id === id)) throw new ApiError(404, "not_found", "Decision not found");
      await cscli.decisionsDelete(id);
      await refreshStreamBans();
    },
    async unban(data: DecisionUnban) {
      const { value } = DecisionUnbanSchema.parse(data);
      if (!activeDecisionRows(await cscli.decisionsRaw()).some((item) => item.value === value)) throw new ApiError(404, "not_found", "Decision not found");
      await cscli.decisionsDeleteByValue(value);
      await refreshStreamBans();
    },
  };
}
