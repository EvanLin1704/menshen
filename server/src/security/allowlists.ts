import { AllowlistEntryInputSchema, AllowlistsSchema } from "@npc/shared";
import type { AllowlistEntryInput } from "@npc/shared";
import type { Cscli } from "../crowdsec/cscli";
import { ApiError } from "../hosts/http";
import { timestamp } from "./common";

export function createAllowlists(cscli: Cscli, now: () => Date) {
  const list = async () => AllowlistsSchema.parse((await cscli.allowlistsList()).map((row) => ({ name: row.name,
    description: (row.description ?? "").slice(0, 4096), createdAt: timestamp(row.created_at), entries: (row.items ?? []).map((entry) => ({
      value: entry.value, note: (entry.description ?? "").replace(/\p{C}/gu, "").slice(0, 200), createdAt: timestamp(entry.created_at),
      expiresAt: !entry.expiration || entry.expiration.startsWith("0001-") ? null : timestamp(entry.expiration),
    })) })));
  const container = async (name: string) => {
    const item = (await list()).find((item) => item.name === name);
    if (!item) throw new ApiError(404, "not_found", "Allowlist not found");
    return item;
  };
  return { list,
    async create(name: string, input: AllowlistEntryInput) {
      const data = AllowlistEntryInputSchema.parse(input);
      const existing = await container(name);
      if (existing.entries.some((item) => item.value === data.value)) throw new ApiError(409, "conflict", "Allowlist entry already exists");
      if (existing.entries.length >= 10000) throw new ApiError(409, "conflict", "Allowlist entry limit reached");
      const seconds = data.expiresAt === null ? undefined : Math.floor((Date.parse(data.expiresAt) - now().getTime()) / 1000);
      if (seconds !== undefined && seconds < 1) throw new ApiError(400, "validation", "Allowlist expiry must be in the future");
      await cscli.allowlistsAdd(name, data.value, data.note, seconds === undefined ? undefined : `${seconds}s`);
      const item = (await container(name)).entries.find((item) => item.value === data.value);
      if (!item) throw new Error("CrowdSec did not return the created allowlist entry");
      return item;
    },
    async remove(name: string, value: string) {
      if (!(await container(name)).entries.some((item) => item.value === value)) throw new ApiError(404, "not_found", "Allowlist entry not found");
      await cscli.allowlistsRemove(name, value);
    },
  };
}
