import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { ApiErrorCode, ApiErrorSchema, IpAddress, z } from "@npc/shared";
import type { Context, ErrorHandler } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { DatabaseConnection } from "../adapters/sqlite";

export const iso = (ms: number): string => new Date(ms).toISOString();
export const opaque = (): string => randomBytes(32).toString("base64url");
export const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex");
export const constantEqual = (a: string, b: string): boolean =>
  timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());

export class AuthError extends Error {
  constructor(public readonly status: ContentfulStatusCode, public readonly code: ApiErrorCode,
    message: string, public readonly details?: z.infer<typeof ApiErrorSchema>["error"]["details"]) { super(message); }
}
export const invalidCredentials = (): AuthError => new AuthError(401, ApiErrorCode.Unauthenticated, "Invalid credentials");
export const forbidden = (): AuthError => new AuthError(403, ApiErrorCode.Forbidden, "Forbidden");
export const conflict = (message: string): AuthError => new AuthError(409, ApiErrorCode.Conflict, message);
export const notFound = (): AuthError => new AuthError(404, ApiErrorCode.NotFound, "Not found");
export const authErrorHandler: ErrorHandler = (error, c) => {
  const failure = error instanceof AuthError ? error : new AuthError(500, ApiErrorCode.Internal, "Internal error");
  return c.json(ApiErrorSchema.parse({ error: { code: failure.code, message: failure.message,
    ...(failure.details === undefined ? {} : { details: failure.details }) } }), failure.status);
};

const inputFields = new Set(["email", "name", "password", "currentPassword", "newPassword", "code",
  "recoveryCode", "challengeId", "role", "isDisabled", "scopes", "expiresAt", "page", "perPage", "id", "actor",
  "objectType", "action", "from", "to"]);

export function input<T extends z.ZodType>(schema: T, value: unknown): z.output<T> {
  const parsed = schema.safeParse(value);
  if (parsed.success) return parsed.data;
  const issues = parsed.error.issues.slice(0, 50).map((issue) => ({ code: issue.code,
    path: issue.path.map((part) => typeof part === "number" ? part : typeof part === "string" && inputFields.has(part) ? part : "field"), message: "Invalid value" }));
  throw new AuthError(400, ApiErrorCode.Validation, "Invalid request", issues);
}

export async function body<T extends z.ZodType>(c: Context, schema: T): Promise<z.output<T>> {
  query(c, z.strictObject({}));
  if (!/^application\/json(?:\s*;|$)/i.test(c.req.header("Content-Type") ?? "")) {
    throw new AuthError(400, ApiErrorCode.Validation, "Expected JSON body");
  }
  const reader = c.req.raw.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) {
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        size += chunk.value.length;
        if (size > 16384) {
          await reader.cancel();
          throw new AuthError(400, ApiErrorCode.Validation, "Request body too large");
        }
        chunks.push(chunk.value);
      }
    } finally { reader.releaseLock(); }
  }
  let value: unknown;
  try { value = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown; }
  catch { throw new AuthError(400, ApiErrorCode.Validation, "Invalid JSON"); }
  return input(schema, value);
}

export function query<T extends z.ZodType>(c: Context, schema: T): z.output<T> {
  const entries = [...new URL(c.req.url).searchParams];
  if (new Set(entries.map(([key]) => key)).size !== entries.length) {
    throw new AuthError(400, ApiErrorCode.Validation, "Duplicate query parameter");
  }
  return input(schema, Object.fromEntries(entries));
}
export async function noBody(c: Context): Promise<void> {
  if (c.req.raw.body) {
    const reader = c.req.raw.body.getReader();
    try {
      const chunk = await reader.read();
      if (!chunk.done) { await reader.cancel(); input(z.never(), null); }
    } finally { reader.releaseLock(); }
  }
  query(c, z.strictObject({}));
}

export function transaction<T>(db: DatabaseConnection, work: () => T): T {
  db.execute("BEGIN IMMEDIATE");
  try { const result = work(); db.execute("COMMIT"); return result; }
  catch (error) { db.execute("ROLLBACK"); throw error; }
}
export function requestIp(c: Context): string {
  const env: unknown = c.env;
  if (env && typeof env === "object" && "requestIP" in env && typeof env.requestIP === "function") {
    const result: unknown = Reflect.apply(env.requestIP, env, [c.req.raw]);
    const parsed = z.object({ address: IpAddress }).nullable().safeParse(result);
    if (parsed.success && parsed.data) return parsed.data.address;
  }
  return "0.0.0.0";
}
export function requestMeta(c: Context): { ip: string; requestId?: string } {
  const id = z.string().min(1).max(256).safeParse(c.get("requestId"));
  return { ip: requestIp(c), ...(id.success ? { requestId: id.data } : {}) };
}
