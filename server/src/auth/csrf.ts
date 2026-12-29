import type { Context } from "hono";
import { constantEqual, forbidden } from "./common";

export const isSafe = (method: string): boolean => ["GET", "HEAD", "OPTIONS"].includes(method);
export function checkFetchSite(c: Context): void {
  const site = c.req.header("Sec-Fetch-Site");
  if (site !== undefined && site !== "same-origin" && site !== "none") throw forbidden();
}
export function checkCsrf(c: Context, token: string): void {
  checkFetchSite(c);
  if (!isSafe(c.req.method) && !constantEqual(c.req.header("X-CSRF-Token") ?? "", token)) throw forbidden();
}
