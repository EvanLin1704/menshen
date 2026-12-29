import { IdParamsSchema, PageQuerySchema, UserCreateSchema, UserPageSchema, UserSchema, UserUpdateSchema, z } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { DatabaseConnection } from "../adapters/sqlite";
import { password } from "../adapters/password";
import { body, input, noBody, query, requestMeta, transaction } from "../auth";
import type { AuthGuard, AuditService } from "../auth";
import { publicUser, UserRowSchema } from "./service";
import type { UserRow, UsersService } from "./service";

export interface UsersDependencies {
  db: DatabaseConnection; users: UsersService; audit: AuditService;
  currentUser(c: Context): UserRow;
  revokeSessions(userId: number): void; revokeTokens(userId: number): void;
}
export function registerUsers(app: Hono, deps: UsersDependencies, guard: AuthGuard): void {
  const { db, users, audit } = deps;
  app.get("/api/v1/users", guard("viewer"), (c) => {
    const page = query(c, PageQuerySchema);
    const count = z.strictObject({ total: z.number().int().nonnegative() }).parse(db.query("SELECT count(*) AS total FROM users")[0]);
    const items = z.array(UserRowSchema).parse(db.query("SELECT * FROM users ORDER BY id LIMIT ? OFFSET ?", [page.perPage, (page.page - 1) * page.perPage])).map(publicUser);
    return c.json(UserPageSchema.parse({ ...page, ...count, items }));
  });
  app.get("/api/v1/users/:id", guard("viewer"), async (c) => {
    await noBody(c); return c.json(publicUser(users.required(input(IdParamsSchema, c.req.param()).id)));
  });
  app.post("/api/v1/users", guard("admin"), async (c) => {
    const data = await body(c, UserCreateSchema), hash = await password.hash(data.password);
    const user = transaction(db, () => {
      deps.currentUser(c);
      const user = users.insert(data, hash);
      audit.record({ actor: c.get("principal"), action: "user.create", objectType: "user", objectId: user.id,
        summary: "User created", diff: publicUser(user), ...requestMeta(c) }); return user;
    });
    return c.json(UserSchema.parse(publicUser(user)), 201);
  });
  app.patch("/api/v1/users/:id", guard("admin"), async (c) => {
    const { id } = input(IdParamsSchema, c.req.param()), data = await body(c, UserUpdateSchema);
    const user = transaction(db, () => {
      const actor = deps.currentUser(c), before = publicUser(users.required(id)), user = users.update(id, actor.id, data);
      if (user.is_disabled) { deps.revokeSessions(id); deps.revokeTokens(id); }
      audit.record({ actor: c.get("principal"), action: "user.update", objectType: "user", objectId: id,
        summary: "User updated", diff: { before, after: publicUser(user) }, ...requestMeta(c) }); return user;
    });
    return c.json(publicUser(user));
  });
  app.delete("/api/v1/users/:id", guard("admin"), async (c) => {
    await noBody(c); const { id } = input(IdParamsSchema, c.req.param());
    transaction(db, () => {
      const actor = deps.currentUser(c); users.delete(id, actor.id);
      audit.record({ actor: c.get("principal"), action: "user.delete", objectType: "user", objectId: id, summary: "User deleted", ...requestMeta(c) });
    });
    return c.body(null, 204);
  });
}
