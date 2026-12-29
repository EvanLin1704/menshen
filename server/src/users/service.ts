import { Email, IdSchema, Name, RoleSchema, TimestampSchema, UserCreateSchema, UserSchema, UserUpdateSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import { password } from "../adapters/password";
import { conflict, input, iso, notFound } from "../auth";

const flag = z.union([z.literal(0), z.literal(1)]);
export const UserRowSchema = z.strictObject({
  id: IdSchema, email: Email, name: Name, password_hash: z.string().min(1).max(1024), role: RoleSchema,
  is_disabled: flag, totp_secret_enc: z.string().max(1024).nullable(), totp_enabled: flag,
  totp_confirmed_at: TimestampSchema.nullable(), totp_last_step: z.number().int().nonnegative().nullable(),
  last_login_at: TimestampSchema.nullable(), created_at: TimestampSchema, updated_at: TimestampSchema,
});
export type UserRow = z.infer<typeof UserRowSchema>;
export function publicUser(row: UserRow) {
  return UserSchema.parse({ id: row.id, email: row.email, name: row.name, role: row.role,
    isDisabled: row.is_disabled === 1, totpEnabled: row.totp_enabled === 1,
    totpConfirmedAt: row.totp_confirmed_at, lastLoginAt: row.last_login_at,
    createdAt: row.created_at, updatedAt: row.updated_at });
}
export function createUsersService(db: DatabaseConnection, now: () => number) {
  const get = (id: number): UserRow | undefined => {
    const row = db.query("SELECT * FROM users WHERE id = ?", [IdSchema.parse(id)])[0];
    return row ? UserRowSchema.parse(row) : undefined;
  };
  const required = (id: number): UserRow => { const user = get(id); if (!user) throw notFound(); return user; };
  const byEmail = (email: string): UserRow | undefined => {
    const row = db.query("SELECT * FROM users WHERE email = ?", [Email.parse(email)])[0];
    return row ? UserRowSchema.parse(row) : undefined;
  };
  const hasUsers = (): boolean => db.query("SELECT id FROM users LIMIT 1").length > 0;
  function insert(value: unknown, hash: string): UserRow {
    const data = input(UserCreateSchema, value);
    if (byEmail(data.email)) throw conflict("Email already exists");
    const stamp = iso(now());
    const row = db.query(`INSERT INTO users (email, name, password_hash, role, is_disabled, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *`,
    [data.email, data.name, hash, data.role, data.isDisabled ? 1 : 0, stamp, stamp])[0];
    return UserRowSchema.parse(row);
  }
  function protect(id: number, actorId: number, losesAdmin: boolean, disablingOrDeleting: boolean): UserRow {
    const user = required(id);
    if (id === actorId && disablingOrDeleting) throw conflict("Cannot delete or disable yourself");
    if (user.role === "admin" && !user.is_disabled && losesAdmin &&
      db.query("SELECT id FROM users WHERE role = 'admin' AND is_disabled = 0 AND id != ? LIMIT 1", [id]).length === 0) {
      throw conflict("Cannot remove the last enabled admin");
    }
    return user;
  }
  return { get, required, byEmail, hasUsers, insert, protect,
    async create(value: unknown) { const data = input(UserCreateSchema, value); return insert(data, await password.hash(data.password)); },
    update(id: number, actorId: number, value: unknown) {
      const data = input(UserUpdateSchema, value);
      const user = protect(id, actorId, data.isDisabled === true || (data.role !== undefined && data.role !== "admin"), data.isDisabled === true);
      const duplicate = data.email === undefined ? undefined : byEmail(data.email);
      if (duplicate && duplicate.id !== id) throw conflict("Email already exists");
      db.execute("UPDATE users SET email = ?, name = ?, role = ?, is_disabled = ?, updated_at = ? WHERE id = ?",
        [data.email ?? user.email, data.name ?? user.name, data.role ?? user.role,
          data.isDisabled === undefined ? user.is_disabled : Number(data.isDisabled), iso(now()), id]);
      return required(id);
    },
    delete(id: number, actorId: number) { protect(id, actorId, true, true); db.execute("DELETE FROM users WHERE id = ?", [id]); },
  };
}
export type UsersService = ReturnType<typeof createUsersService>;
