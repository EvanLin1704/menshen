import { expect, test } from "bun:test";
import { join } from "node:path";
import { AccessLogPageSchema, ApiErrorSchema, ApiErrorCode, AuditPageSchema, SettingsMutationResponseSchema, SettingsSchema } from "@npc/shared";
import { wiredFixture } from "../hosts/testing";
import { httpRaw } from "./testing";

test("access log API: anonymous 401, viewer read, strict queries and settings audit round trip", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    expect((await f.raw("/logs/access")).status).toBe(401);
    expect((await admin.request("/users", "POST", { email: "viewer@example.test", name: "Viewer", password: "viewer-password", role: "viewer" })).status).toBe(201);
    const viewer = await f.identity("viewer@example.test", "viewer-password");
    f.files.mkdir(join(f.config.dataDir, "logs/access"));
    f.files.writeText(join(f.config.dataDir, "logs/access/http.log"), JSON.stringify(httpRaw(1)) + "\n");
    const response = await viewer.request("/logs/access?stopped=false"); expect(response.status).toBe(200);
    expect(AccessLogPageSchema.parse(await response.json()).items).toHaveLength(1);
    for (const suffix of ["?unknown=1", "?limit=501", "?kind=stream&stopped=false", "?streamId=1", "?limit=1&limit=2", "?stopped=no", "?cursor=bad%25", "?from=2026-11-21T00:00:00Z&to=2026-11-20T00:00:00Z"]) {
      const invalid = await viewer.request("/logs/access" + suffix); expect(invalid.status).toBe(400);
      expect(ApiErrorSchema.parse(await invalid.json()).error.code).toBe(ApiErrorCode.Validation);
    }
    expect((await viewer.request("/settings", "PATCH", { logs: { enabled: false } })).status).toBe(403);
    const before = SettingsSchema.parse(await (await admin.request("/settings")).json());
    expect(before.logs).toEqual({ enabled: true, retentionDays: 7, maxTotalMiB: 1024 });
    const patch = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { logs: { enabled: false, retentionDays: 2, maxTotalMiB: 64 } })).json());
    expect(patch.item.logs).toEqual({ enabled: false, retentionDays: 2, maxTotalMiB: 64 }); expect(patch.apply.status).toBe("applied");
    const generation = f.areas.engine.status().currentGeneration!;
    expect([...f.areas.engine.generationFiles(generation)!.values()].join("\n")).not.toContain("npc_access");
    const retention = SettingsMutationResponseSchema.parse(await (await admin.request("/settings", "PATCH", { logs: { retentionDays: 5 } })).json());
    expect(retention.apply.status).toBe("unchanged");
    expect(SettingsSchema.parse(await (await admin.request("/settings")).json()).logs).toEqual({ enabled: false, retentionDays: 5, maxTotalMiB: 64 });
    const disabledPage = AccessLogPageSchema.parse(await (await viewer.request("/logs/access")).json());
    expect(disabledPage.enabled).toBe(false); expect(disabledPage.items).toHaveLength(1);
    const audit = AuditPageSchema.parse(await (await admin.request("/audit?action=logs.settings.update")).json()); expect(audit.total).toBe(2);
    expect((await admin.request("/settings", "PATCH", { logs: { enabled: true } })).status).toBe(200);
    for (const logs of [{ retentionDays: 0 }, { maxTotalMiB: 63 }, { enabled: "false" }, {}]) expect((await admin.request("/settings", "PATCH", { logs })).status).toBe(400);
  } finally { f.cleanup(); }
}, 20000);
