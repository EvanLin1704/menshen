import { BACKUP_MAX_BYTES, BackupCreateRequestSchema, BackupRestoreFieldsSchema, BackupRestoreResponseSchema, z } from "@npc/shared";
import type { Context, Hono, MiddlewareHandler } from "hono";
import { deleteCookie } from "hono/cookie";
import type { AuditService, AuthGuard } from "../auth";
import { body, query, requestMeta } from "../auth";
import { constantEqual, invalidCredentials } from "../auth/common";
import { createRateLimiter } from "../auth/rate-limit";
import { password } from "../adapters/password";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import { ApiError } from "../hosts/http";
import { INVALID_BACKUP } from "./format";
import type { BackupService } from "./service";

const PasswordRow = z.strictObject({ password_hash: z.string().min(1).max(1024) });
const invalid = () => new ApiError(400, "validation", "Invalid restore form");
async function restoreForm(c: Context) {
  query(c, z.strictObject({}));
  const contentType = c.req.header("Content-Type") ?? "";
  if (!/^multipart\/form-data\s*;/i.test(contentType) || contentType.length > 256) throw invalid();
  const reader = c.req.raw.body?.getReader();
  if (!reader) throw invalid();
  const chunks: Uint8Array[] = []; let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read(); if (chunk.done) break;
      size += chunk.value.length;
      if (size > BACKUP_MAX_BYTES + 16384) { await reader.cancel(); throw invalid(); }
      chunks.push(chunk.value);
    }
  } finally { reader.releaseLock(); }
  let form: FormData;
  try { form = await new Response(Buffer.concat(chunks), { headers: { "Content-Type": contentType } }).formData(); }
  catch { throw invalid(); }
  const keys = [...form.keys()];
  if (keys.length !== 3 || new Set(keys).size !== 3 || keys.some((key) => !["file", "passphrase", "currentPassword"].includes(key))) throw invalid();
  const file = form.get("file");
  if (!(file instanceof File) || file.size < 1 || file.size > BACKUP_MAX_BYTES) throw invalid();
  const fields = BackupRestoreFieldsSchema.parse({ currentPassword: form.get("currentPassword"), passphrase: form.get("passphrase") });
  return { file, fields };
}

export function restartAfterResponse(env: unknown, restart: () => void, logger: Logger): void {
  setTimeout(() => {
    void (async () => {
      if (env && typeof env === "object" && "stop" in env && typeof env.stop === "function") await Reflect.apply(env.stop, env, [false]);
      restart();
    })().catch(() => { logger.error("Restore restart failed"); });
  }, 0);
}

export function registerBackup(app: Hono, backup: BackupService, deps: { db: DatabaseConnection; audit: AuditService;
  now: () => Date; logger: Logger; restart?: () => void }, guard: AuthGuard): void {
  const rate = createRateLimiter(() => deps.now().getTime());
  let busy = false, pending = false;
  const exclusive: MiddlewareHandler = async (_c, next) => {
    if (busy || pending) throw new ApiError(409, "conflict", "A backup or restore is already in progress");
    busy = true;
    try { await next(); } finally { busy = false; }
  };
  const authorize = async (c: Context, currentPassword: string) => {
    const userId = c.get("principal").userId;
    const read = () => PasswordRow.parse(deps.db.query("SELECT password_hash FROM users WHERE id = ?", [userId ?? 0])[0]).password_hash;
    const hash = read();
    if (!await password.verify(currentPassword, hash)) throw invalidCredentials();
    const recheck = async () => {
      await guard("admin")(c as Parameters<ReturnType<AuthGuard>>[0], async () => {});
      if (c.get("principal").userId !== userId || !constantEqual(hash, read())) throw invalidCredentials();
    };
    await recheck(); return recheck;
  };
  app.post("/backup", guard("admin"), rate("backup", true), exclusive, async (c) => {
    const input = await body(c, BackupCreateRequestSchema), recheck = await authorize(c, input.currentPassword);
    const { bytes, manifest } = await backup.create(input.passphrase); await recheck();
    deps.audit.record({ actor: c.get("principal"), action: "backup.create", objectType: "backup", summary: "Encrypted backup downloaded",
      diff: { createdAt: manifest.createdAt, appVersion: manifest.appVersion }, ...requestMeta(c) });
    const stamp = manifest.createdAt.replaceAll(/[-:]/g, "").replace("T", "-").slice(0, 13);
    c.header("Content-Type", "application/octet-stream");
    c.header("Content-Disposition", `attachment; filename="npc-backup-${manifest.hostname}-${stamp}.npcbak"`);
    return c.body(new Uint8Array(bytes));
  });
  app.post("/backup/restore", guard("admin"), rate("backup", true), exclusive, async (c) => {
    if (!deps.restart) throw new ApiError(500, "internal", "Restore restart is unavailable");
    const { file, fields } = await restoreForm(c), recheck = await authorize(c, fields.currentPassword);
    let manifest;
    try { manifest = await backup.stage(new Uint8Array(await file.arrayBuffer()), fields.passphrase, recheck); }
    catch (error) {
      if (error instanceof Error && error.message === INVALID_BACKUP) throw new ApiError(400, "validation", INVALID_BACKUP);
      if (error instanceof Error && error.message === "A restore is already pending") throw new ApiError(409, "conflict", error.message);
      throw error;
    }
    deps.audit.record({ actor: c.get("principal"), action: "backup.restore", objectType: "backup", summary: "Restore staged; restart requested",
      diff: { createdAt: manifest.createdAt, appVersion: manifest.appVersion }, ...requestMeta(c) });
    pending = true;
    deleteCookie(c, "npc_session", { path: "/", httpOnly: true, sameSite: "Strict" });
    const response = c.json(BackupRestoreResponseSchema.parse({ status: "restarting", backupCreatedAt: manifest.createdAt, appVersion: manifest.appVersion }), 202);
    restartAfterResponse(c.env, deps.restart, deps.logger);
    return response;
  });
}
