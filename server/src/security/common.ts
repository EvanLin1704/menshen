import { TimestampSchema } from "@npc/shared";
import type { PageQuery } from "@npc/shared";
import { ApiError } from "../hosts/http";

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
export const timestamp = (value: string | undefined): string => {
  if (!value || !Number.isFinite(Date.parse(value))) throw new Error("Invalid CrowdSec timestamp");
  return TimestampSchema.parse(new Date(value).toISOString());
};
export function page<T>(items: T[], query: PageQuery) {
  const start = (query.page - 1) * query.perPage;
  return { page: query.page, perPage: query.perPage, total: items.length, items: items.slice(start, start + query.perPage) };
}
export function exclusive<T, Args extends unknown[]>(operation: (...args: Args) => Promise<T>): (...args: Args) => Promise<T> {
  let running = false;
  return async (...args) => {
    if (running) throw new ApiError(409, "conflict", "Operation already running");
    running = true;
    try { return await operation(...args); } finally { running = false; }
  };
}
