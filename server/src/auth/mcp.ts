import type { Context } from "hono";
import type { UsersService } from "../users";
import type { ApiTokens } from "./api-tokens";
import { invalidCredentials } from "./common";
import { createFailureLimiter } from "./rate-limit";
import { PrincipalSchema } from "./types";
import type { Principal } from "./types";

export interface McpCaller { principal: Principal; tokenId: number; tokenName: string; mayPropose: boolean }
export function createMcpAuthenticator(users: UsersService, tokens: ApiTokens, now: () => number) {
  const failures = createFailureLimiter(now);
  return (c: Context): McpCaller => {
    const match = /^Bearer (npc_[A-Za-z0-9]{40})$/i.exec(c.req.header("Authorization") ?? "");
    const token = match?.[1] ? tokens.resolve(match[1]) : undefined;
    const user = token?.scopes.includes("mcp") ? users.get(token.user_id) : undefined;
    if (!token || !user || user.is_disabled || user.role !== "admin") {
      failures.check(c);
      failures.record(c);
      c.header("WWW-Authenticate", "Bearer");
      throw invalidCredentials();
    }
    return { principal: PrincipalSchema.parse({ kind: "api_token", userId: user.id, role: user.role, tokenScopes: ["read"], label: user.email }),
      tokenId: token.id, tokenName: token.name, mayPropose: token.scopes.includes("mcp_propose") };
  };
}
