import type { Context } from "hono";
import type { SecuritySettings } from "@npc/shared";
import { forbidden, requestIp } from "../common";

export function relyingParty(c: Context, settings: SecuritySettings): { rpID: string; origin: string } {
  const url = new URL(c.req.url), host = c.req.header("Host") ?? url.host;
  if (!host || /[\s/@\\?#]/.test(host)) throw forbidden();
  let authority: URL;
  try { authority = new URL(`https://${host}`); } catch { throw forbidden(); }
  if (authority.host.toLowerCase() !== host.toLowerCase() && `${authority.hostname}:443` !== host.toLowerCase()) throw forbidden();
  const admin = settings.adminHost, peer = requestIp(c);
  const forwarded = settings.adminHost.enabled && authority.hostname === admin.domainName &&
    (peer === "127.0.0.1" || peer === "::1") && c.req.header("X-Forwarded-Proto") === "https";
  const scheme = forwarded ? "https:" : url.protocol;
  if (scheme !== "https:" && !(scheme === "http:" && authority.hostname === "localhost")) throw forbidden();
  const origin = new URL(`${scheme}//${host}`).origin;
  const supplied = c.req.header("Origin");
  if (supplied !== undefined && supplied !== origin) throw forbidden();
  return { rpID: authority.hostname, origin };
}
