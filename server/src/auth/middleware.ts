import { ApiErrorCode } from "@npc/shared";
import { getCookie } from "hono/cookie";
import type { Context, MiddlewareHandler } from "hono";
import type { UsersService } from "../users";
import type { Sessions } from "./sessions";
import type { ApiTokens } from "./api-tokens";
import type { AuthGuard } from "./types";
import { PrincipalSchema } from "./types";
import { AuthError, forbidden, invalidCredentials } from "./common";
import { checkCsrf, checkFetchSite, isSafe } from "./csrf";

const rank = (role: "viewer" | "operator" | "admin"): number => role === "admin" ? 2 : role === "operator" ? 1 : 0;
export function createAuthMiddleware(users: UsersService, sessions: Sessions, tokens: ApiTokens) {
  const setupGate: MiddlewareHandler = async (c, next) => {
    const path = c.req.path;
    if (!users.hasUsers() && path.startsWith("/api/") && path !== "/api/v1/setup" && !path.startsWith("/api/v1/setup/")) {
      throw new AuthError(403, ApiErrorCode.SetupRequired, "Initial setup required");
    }
    if (path.startsWith("/api/")) { c.header("Cache-Control", "no-store"); checkFetchSite(c); }
    await next();
  };
  const requireAuth: AuthGuard = (minimum, access) => async (c, next) => {
    if (!users.hasUsers()) throw new AuthError(403, ApiErrorCode.SetupRequired, "Initial setup required");
    checkFetchSite(c);
    const authorization = c.req.header("Authorization");
    if (authorization !== undefined) {
      const match = /^Bearer (npc_[A-Za-z0-9]{40})$/i.exec(authorization);
      const token = match?.[1] ? tokens.resolve(match[1]) : undefined;
      const user = token ? users.get(token.user_id) : undefined;
      if (!token || !user || user.is_disabled) throw invalidCredentials();
      if (!token.scopes.includes(isSafe(c.req.method) ? "read" : "write")) throw forbidden();
      c.set("principal", PrincipalSchema.parse({ kind: "api_token", userId: user.id, role: user.role,
        tokenScopes: token.scopes, label: user.email }));
      c.set("authTokenId", token.id); c.set("authSessionId", undefined);
    } else {
      const session = sessions.resolve(getCookie(c, "npc_session") ?? "", access !== "background");
      const user = session ? users.get(session.user_id) : undefined;
      if (!session || !user || user.is_disabled) throw invalidCredentials();
      checkCsrf(c, session.csrf_token);
      c.set("principal", PrincipalSchema.parse({ kind: "user", userId: user.id, role: user.role, label: user.email }));
      c.set("authSessionId", session.id); c.set("authTokenId", undefined);
    }
    if (rank(c.get("principal").role) < rank(minimum)) throw forbidden();
    await next();
  };
  const currentUser = (c: Context) => {
    const principal = c.get("principal"), id = principal.userId;
    const user = id === undefined ? undefined : users.get(id);
    if (!user || user.is_disabled) throw invalidCredentials();
    const sessionId = c.get("authSessionId"), tokenId = c.get("authTokenId");
    if (sessionId && !sessions.get(sessionId)) throw invalidCredentials();
    if (tokenId !== undefined) {
      const token = tokens.get(tokenId);
      if (!token || !tokens.isActive(tokenId) || token.user_id !== user.id) throw invalidCredentials();
    }
    if (user.role !== principal.role) throw forbidden();
    return user;
  };
  const anonymousCsrf: MiddlewareHandler = async (c, next) => {
    const session = sessions.resolve(getCookie(c, "npc_session") ?? "");
    if (session) checkCsrf(c, session.csrf_token);
    await next();
  };
  return { setupGate, requireAuth, currentUser, anonymousCsrf };
}
