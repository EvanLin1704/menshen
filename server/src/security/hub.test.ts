import { expect, test } from "bun:test";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { HubOperationResultSchema } from "@npc/shared";
import { securityFixture } from "./testing";

test("hub update/upgrade share a 409 lock, return rollback results and invalidate rule cache", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(); await admin.request("/security/appsec-rules");
    let finish: (() => void) | undefined;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    f.hubOperation(async () => { await pending; return { outcome: "rolled_back", changed: [], error: "Snapshot restored" }; });
    const running = admin.request("/security/hub/upgrade", "POST");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect((await admin.request("/security/hub/update", "POST")).status).toBe(409);
    expect((await admin.request("/security/hub/upgrade", "POST")).status).toBe(409);
    finish?.(); expect(HubOperationResultSchema.parse(await (await running).json()).outcome).toBe("rolled_back");
    await admin.request("/security/appsec-rules"); expect(f.commands.filter((args) => args[0] === "appsec-rules")).toHaveLength(2);
    expect(f.db.query("SELECT action FROM audit_log WHERE action = 'security.hub.upgrade'")).toHaveLength(1);
  } finally { f.cleanup(); }
});

test("hub retention keeps the latest two operation snapshots, safely deletes symlinks and preserves targets", async () => {
  const f = await securityFixture();
  try {
    const snapshots: string[] = [];
    const root = join(f.config.crowdsecDir, "snapshots");
    f.files.mkdir(root); const target = join(f.config.crowdsecDir, "target"); f.files.writeText(target, "preserve");
    f.hubOperation(() => {
      const name = `hub-${randomUUID()}`; snapshots.push(name); f.files.mkdir(join(root, name));
      f.files.writeText(join(root, name, "binary"), "snapshot"); f.files.symlink(target, join(root, name, "link"));
      f.db.execute("UPDATE settings SET value = ? WHERE key = 'security.hub'", [JSON.stringify({ snapshot: name, lastUpdateAt: null, lastUpgradeAt: null })]);
      return Promise.resolve({ outcome: "unchanged", changed: [] });
    });
    for (let index = 0; index < 4; index++) await f.areas.security.hub.operate(true);
    expect(f.files.list(root).filter((name) => name.startsWith("hub-")).sort()).toEqual(snapshots.slice(-2).sort());
    expect(f.files.readText(target)).toBe("preserve");
  } finally { f.cleanup(); }
});
