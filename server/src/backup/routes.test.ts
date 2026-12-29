import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { join } from "node:path";
import { ApiErrorSchema, BackupRestoreResponseSchema } from "@npc/shared";
import { createApp } from "../app";
import { password } from "../adapters/password";
import { createLogger } from "../adapters/logger";
import { createSessions } from "../auth/sessions";
import { securityFixture } from "../security/testing";
import { decode, INVALID_BACKUP } from "./format";
import { restartAfterResponse } from "./routes";

const secret = "test-password-123456", passphrase = "a private backup passphrase";
const fixtures: Awaited<ReturnType<typeof securityFixture>>[] = [];
afterEach(() => { for (const f of fixtures.splice(0)) f.cleanup(); });
async function fixture() {
  const f = await securityFixture(); fixtures.push(f); await f.admin();
  let restarts = 0;
  const app = createApp({ areas: f.areas, files: f.files, logger: createLogger("test", () => {}), restart: () => { restarts++; } });
  const sessions = createSessions(f.db, () => f.now().getTime());
  const headers = (userId = 1) => { const session = sessions.create(userId, { ip: "192.0.2.1" }); return { Cookie: `npc_session=${session.secret}`, "X-CSRF-Token": session.row.csrf_token }; };
  const auth = headers();
  const create = (sent = auth, currentPassword = secret) => app.request("/api/v1/backup", { method: "POST", headers: { ...sent, "Content-Type": "application/json" }, body: JSON.stringify({ currentPassword, passphrase }) });
  const form = (bytes: Uint8Array, currentPassword = secret, phrase = passphrase) => {
    const data = new FormData(); data.set("file", new File([new Uint8Array(bytes)], "private-name.npcbak"));
    data.set("currentPassword", currentPassword); data.set("passphrase", phrase); return data;
  };
  const restore = (data: FormData, sent = auth) => app.request("/api/v1/backup/restore", { method: "POST", headers: sent, body: data });
  return { ...f, app, headers, auth, create, form, restore, restarts: () => restarts };
}
describe("backup routes through the wired app", () => {
  test("both operations require admin, CSRF, and the current password", async () => {
    const f = await fixture();
    for (const role of ["viewer", "operator"]) {
      f.db.execute("INSERT INTO users (email, name, password_hash, role, is_disabled, created_at, updated_at) SELECT ?, ?, password_hash, ?, 0, created_at, updated_at FROM users WHERE id = 1", [`${role}@test.invalid`, role, role]);
      const id = f.db.query<{ id: number }>("SELECT id FROM users WHERE role = ?", [role])[0]!.id;
      expect((await f.create(f.headers(id))).status).toBe(403);
      expect((await f.restore(f.form(Buffer.from("invalid")), f.headers(id))).status).toBe(403);
    }
    const noCsrf = { ...f.auth, "X-CSRF-Token": "" };
    expect((await f.create(noCsrf)).status).toBe(403);
    expect((await f.restore(f.form(Buffer.from("invalid")), noCsrf)).status).toBe(403);
    expect((await f.create(f.auth, "wrong current password")).status).toBe(401);
    expect((await f.restore(f.form(Buffer.from("invalid"), "wrong current password"))).status).toBe(401);
    expect(f.commands.filter((args) => args[0] === "allowlists" && args[1] === "list")).toHaveLength(0);
  });
  test("download, audited stage, 202 and deferred restart; credentials never enter logs or audits", async () => {
    const f = await fixture(), download = await f.create();
    expect(download.status).toBe(200); expect(download.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(download.headers.get("Content-Disposition")).toMatch(/^attachment; filename="npc-backup-[a-zA-Z0-9._-]+-20261030-1200.npcbak"$/);
    expect(download.headers.get("Cache-Control")).toBe("no-store");
    const bytes = new Uint8Array(await download.arrayBuffer()), decoded = await decode(bytes, passphrase);
    const response = await f.restore(f.form(bytes));
    expect(response.status).toBe(202); expect(response.headers.get("Set-Cookie")).toContain("Max-Age=0");
    expect(BackupRestoreResponseSchema.parse(await response.json())).toEqual({ status: "restarting", backupCreatedAt: decoded.manifest.createdAt, appVersion: decoded.manifest.appVersion });
    expect(f.files.exists(join(f.config.dataDir, ".restore-pending/complete"))).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 10)); expect(f.restarts()).toBe(1);
    expect((await f.restore(f.form(bytes))).status).toBe(409);
    const audit = f.db.query<{ action: string }>("SELECT action FROM audit_log WHERE action LIKE 'backup.%' ORDER BY id");
    expect(audit.map((row) => row.action)).toEqual(["backup.create", "backup.restore"]);
    const logs = JSON.stringify(f.db.query("SELECT * FROM audit_log")) + f.lines.join();
    for (const value of [secret, passphrase, "private-name.npcbak"]) expect(logs).not.toContain(value);
  });
  test("uniform archive errors and strict multipart fields never stage or restart", async () => {
    const f = await fixture(), bytes = new Uint8Array(await (await f.create()).arrayBuffer());
    for (const form of [f.form(bytes, secret, "wrong backup passphrase"), f.form(bytes.subarray(0, -1))]) {
      const response = await f.restore(form); expect(response.status).toBe(400);
      expect(ApiErrorSchema.parse(await response.json()).error.message).toBe(INVALID_BACKUP);
    }
    const duplicate = f.form(bytes); duplicate.append("passphrase", passphrase);
    const extra = f.form(bytes); extra.set("unexpected", "secret");
    const missing = f.form(bytes); missing.delete("file");
    for (const form of [duplicate, extra, missing]) expect((await f.restore(form)).status).toBe(400);
    expect((await f.app.request("/api/v1/backup/restore", { method: "POST", headers: { ...f.auth, "Content-Type": "multipart/form-data; boundary=bad" }, body: "broken" })).status).toBe(400);
    expect(f.restarts()).toBe(0); expect(f.files.exists(join(f.config.dataDir, ".restore-pending"))).toBe(false);
  });
  test("a demotion during password verification prevents backup creation", async () => {
    const f = await fixture(), entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
    const original = password.verify;
    const spy = spyOn(password, "verify").mockImplementation(async (plain, hash) => { const valid = await original(plain, hash); entered.resolve(); await resume.promise; return valid; });
    try {
      const request = f.create(); await entered.promise; f.db.execute("UPDATE users SET role = 'viewer' WHERE id = 1"); resume.resolve();
      expect((await request).status).toBe(403);
      expect(f.db.query("SELECT * FROM audit_log WHERE action = 'backup.create'")).toHaveLength(0);
    } finally { resume.resolve(); spy.mockRestore(); }
  });
  test("the streamed upload cap is enforced without trusting Content-Length", async () => {
    const f = await fixture(); let cancelled = false;
    const body = new ReadableStream<Uint8Array>({ pull(controller) { controller.enqueue(new Uint8Array(1024 * 1024)); }, cancel() { cancelled = true; } });
    const response = await f.app.request("/api/v1/backup/restore", { method: "POST", headers: { ...f.auth, "Content-Type": "multipart/form-data; boundary=test", "Content-Length": "1" }, body });
    expect(response.status).toBe(400); expect(cancelled).toBe(true); expect(f.restarts()).toBe(0);
  });
  test("normal shutdown waits for Bun to finish draining the response", async () => {
    const drained = Promise.withResolvers<void>(), calls: unknown[] = [];
    restartAfterResponse({ stop(force: boolean) { calls.push(force); return drained.promise; } }, () => calls.push("shutdown"), createLogger("test", () => {}));
    expect(calls).toEqual([]); await new Promise((resolve) => setTimeout(resolve, 10)); expect(calls).toEqual([false]);
    drained.resolve(); await new Promise((resolve) => setTimeout(resolve, 0)); expect(calls).toEqual([false, "shutdown"]);
  });
});
