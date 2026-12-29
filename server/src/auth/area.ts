import type { Hono } from "hono";
import { createAuditService, registerAudit } from "../audit";
import { createUsersService, registerUsers } from "../users";
import { createApiTokens } from "./api-tokens";
import { authErrorHandler } from "./common";
import { createLockout } from "./lockout";
import { createMcpAuthenticator } from "./mcp";
import { createAuthMiddleware } from "./middleware";
import { registerAuth } from "./routes";
import { registerPasskeys } from "./passkeys/routes";
import { createSessions } from "./sessions";
import { createSetup } from "./setup";
import { PrincipalSchema } from "./types";
import type { AuthDependencies, Principal } from "./types";

export function createAuthArea(deps: AuthDependencies) {
  const { db, now } = deps;
  const users = createUsersService(db, now), sessions = createSessions(db, now), tokens = createApiTokens(db, now);
  const audit = createAuditService(db, now), lockout = createLockout(db, now, deps);
  const setup = createSetup(db, users, now), middleware = createAuthMiddleware(users, sessions, tokens);
  return {
    requireAuth: middleware.requireAuth,
    authenticateMcp: createMcpAuthenticator(users, tokens, now),
    audit,
    administrator(this: void, id: number): Principal | null {
      const user = users.get(id);
      return user && !user.is_disabled && user.role === "admin" ? PrincipalSchema.parse({ kind: "user", userId: user.id, role: user.role, label: user.email }) : null;
    },
    startup(): void { lockout.prune(); setup.startup(); },
    registerRoutes(app: Hono): void {
      app.onError(authErrorHandler);
      app.use("*", middleware.setupGate);
      registerAuth(app, { ...deps, users, sessions, tokens, audit, setup, middleware, lockout });
      registerPasskeys(app, { ...deps, users, sessions, audit, middleware, lockout });
      registerUsers(app, { db, users, audit, currentUser: middleware.currentUser,
        revokeSessions: (id) => sessions.revokeAllForUser(id), revokeTokens: (id) => tokens.revokeAllForUser(id) }, middleware.requireAuth);
      registerAudit(app, { audit }, middleware.requireAuth);
    },
  };
}
