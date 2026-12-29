import { createHmac } from "node:crypto";
import { join } from "node:path";
import { Hono } from "hono";
import { SessionInfoSchema, UserSchema } from "@npc/shared";
import type { Role } from "@npc/shared";
import migration from "../../migrations/0002_auth.sql" with { type: "text" };
import { createTestLayout } from "../testing/fixtures";
import { createLogger } from "../adapters/logger";
import { openDatabase } from "../adapters/sqlite";
import { createSecretBox } from "../adapters/secrets";
import { createAuthArea } from "./area";
import { createSessions } from "./sessions";
import { createUsersService } from "../users";
import { base32Decode } from "./totp";

export const TEST_PASSWORD = "test password with enough length";
export const TEST_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
export const parseJson = async (response: Response): Promise<unknown> => await response.json() as unknown;
export const cookieFrom = (response: Response): string => response.headers.get("Set-Cookie")?.split(";")[0] ?? "";
export function codeAt(secret: string, now: number): string {
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(now / 30000)));
  const mac = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  return ((mac.readUInt32BE(mac.readUInt8(19) & 15) & 0x7fffffff) % 1000000).toString().padStart(6, "0");
}
export function fixture() {
  const layout = createTestLayout(), db = openDatabase(join(layout.config.dataDir, "auth.sqlite"), layout.files);
  db.migrate(); db.migrate([{ name: "0002_auth.sql", sql: migration }]);
  let time = Date.UTC(2030, 0, 1);
  const now = () => time;
  const lines: string[] = [], logger = createLogger("auth-test", (line) => { lines.push(line); });
  const secrets = createSecretBox(Buffer.alloc(32, 7));
  const deps = { db, now, logger, files: layout.files, secrets };
  const area = createAuthArea(deps); area.startup();
  const app = new Hono(); area.registerRoutes(app);
  app.get("/healthz", (c) => c.json({ status: "ok" }));
  app.get("/api/v1/probe/:role", area.requireAuth("operator"), (c) => c.json(c.get("principal")));
  app.post("/api/v1/probe", area.requireAuth("operator"), (c) => c.json(c.get("principal")));
  const users = createUsersService(db, now), sessions = createSessions(db, now);
  const request = (path: string, method = "GET", data?: unknown, headers: Record<string, string> = {}, ip = "192.0.2.1") =>
    app.request(path.startsWith("http") ? path : `http://localhost${path}`, {
      method, headers: { ...(data === undefined ? {} : { "Content-Type": "application/json" }), ...headers },
      ...(data === undefined ? {} : { body: JSON.stringify(data) }),
    }, { requestIP: () => ({ address: ip }) });
  return {
    ...layout, db, now, area, app, users, sessions, lines, deps, secrets, request,
    advance(ms: number) { time += ms; },
    async setup(url = "http://localhost/api/v1/setup") {
      const response = await request(url, "POST", { email: "admin@example.com", name: "Admin", password: TEST_PASSWORD });
      const session = SessionInfoSchema.parse(await parseJson(response));
      return { response, session, cookie: cookieFrom(response), headers: { Cookie: cookieFrom(response), "X-CSRF-Token": session.csrfToken } };
    },
    seed(role: Role, suffix: string = role) {
      const admin = users.byEmail("admin@example.com"); if (!admin) throw new Error("Set up first");
      const user = users.insert({ email: `${suffix}@example.com`, name: suffix, role, password: TEST_PASSWORD }, admin.password_hash);
      return UserSchema.parse({ id: user.id, email: user.email, name: user.name, role, isDisabled: false,
        totpEnabled: false, totpConfirmedAt: null, lastLoginAt: null, createdAt: user.created_at, updatedAt: user.updated_at });
    },
    headers(userId: number) {
      const created = sessions.create(userId, { ip: "192.0.2.1" });
      return { Cookie: `npc_session=${created.secret}`, "X-CSRF-Token": created.row.csrf_token };
    },
    cleanup() { db.close(); layout.cleanup(); },
  };
}
