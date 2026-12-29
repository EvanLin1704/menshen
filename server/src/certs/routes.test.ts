import { expect, test } from "bun:test";
import { Hono } from "hono";
import { CertificateMutationResponseSchema, CertificatePageSchema, DnsCredentialSchema, ApiErrorSchema, ApiErrorCode } from "@npc/shared";
import { createCertificatesArea } from "./routes";
import { setupFixture, admin, viewer, custom, acme, rsa3072CaPem, p521CaPem } from "./testing/fixture";
import type { Principal } from "./types";

function routesFixture() {
  const f = setupFixture();
  let actor: Principal = admin;
  let inUse = false;
  let reloads = 0;
  const roles: string[] = [];
  const area = createCertificatesArea({ db: f.db, files: f.files, spawn: f.spawn, secrets: f.secrets, logger: f.logger,
    now: f.now, legoBinary: "/usr/local/bin/lego", dataDir: f.config.dataDir,
    reload: () => { reloads++; return Promise.resolve(true); }, usage: { isInUse: () => inUse } });
  const app = new Hono();
  area.registerRoutes(app, (role) => async (c, next) => { roles.push(role); c.set("principal", actor); await next(); });
  const request = (path: string, method = "GET", input?: unknown) => app.request(`/api/v1${path}`, {
    method, ...(input === undefined ? {} : { headers: { "Content-Type": "application/json" }, body: JSON.stringify(input) }),
  });
  return { ...f, app, area, request, roles, reloads: () => reloads,
    setActor(value: Principal) { actor = value; }, setInUse(value: boolean) { inUse = value; } };
}
test.each([["RSA-3072", rsa3072CaPem], ["P-521", p521CaPem]])("%s client CA API upload returns nullable keyType in the existing envelope", async (name, certificatePem) => {
  const f = routesFixture();
  try {
    const response = await f.request("/certificates", "POST", { provider: "custom", kind: "client_ca", name, certificatePem });
    expect(response.status).toBe(201);
    const { item, apply } = CertificateMutationResponseSchema.parse(await response.json());
    expect(item).toMatchObject({ name, kind: "client_ca", status: "issued", keyType: null });
    expect(apply.status).toBe("unchanged");
    expect(CertificatePageSchema.parse(await (await f.request("/certificates")).json()).items).toEqual([item]);
    expect(await (await f.request(`/certificates/${item.id}/certificate.pem`)).text()).toBe(certificatePem);
  } finally { f.cleanup(); }
});
test("every certificate route validates its JSON boundary, ownership, delete guard, metadata and public-only download", async () => {
  const f = routesFixture();
  try {
    const created = await f.request("/certificates", "POST", custom);
    expect(created.status).toBe(201);
    const mutation = CertificateMutationResponseSchema.parse(await created.json());
    expect(mutation.apply.status).toBe("unchanged");
    const id = mutation.item.id;
    const list = await f.request("/certificates?page=1&perPage=1");
    expect(CertificatePageSchema.parse(await list.json()).total).toBe(1);
    expect((await f.request(`/certificates/${id}`)).status).toBe(200);
    const pem = await f.request(`/certificates/${id}/certificate.pem`);
    expect(pem.headers.get("Content-Type")).toBe("application/x-pem-file");
    const content = await pem.text();
    expect(content).toContain("BEGIN CERTIFICATE");
    expect(content).not.toContain("PRIVATE KEY");
    const renamed = await f.request(`/certificates/${id}`, "PATCH", { name: "Renamed" });
    expect(CertificateMutationResponseSchema.parse(await renamed.json()).item.name).toBe("Renamed");
    f.setActor(viewer);
    expect((await f.request(`/certificates/${id}`, "PATCH", { name: "No" })).status).toBe(403);
    f.setActor(admin); f.setInUse(true);
    const conflict = await f.request(`/certificates/${id}`, "DELETE");
    expect(conflict.status).toBe(409);
    expect(ApiErrorSchema.parse(await conflict.json()).error.code).toBe(ApiErrorCode.Conflict);
    f.setInUse(false);
    expect((await f.request(`/certificates/${id}`, "DELETE")).status).toBe(200);
    expect((await f.request(`/certificates/${id}`)).status).toBe(404);
    expect((await f.request("/certificates/abc")).status).toBe(400);
    expect((await f.request("/certificates?unexpected=1")).status).toBe(400);
    expect((await f.request("/certificates", "POST", { ...custom, ownerUserId: 9 })).status).toBe(400);
    expect((await f.request("/certificates", "POST", { ...custom, privateKeyPem: "bad-secret" })).status).toBe(400);
    expect((await f.request("/certificates", "POST", { name: "x".repeat(200_001) })).status).toBe(400);
    expect((await f.app.request("/api/v1/certificates", { method: "POST", body: "{bad", headers: { "Content-Type": "application/json" } })).status).toBe(400);
    expect((await f.app.request("/api/v1/certificates", { method: "POST", body: "no JSON" })).status).toBe(400);
    expect(f.roles).toContain("operator");
    expect(f.roles).toContain("viewer");
  } finally { f.cleanup(); }
});
test("renew route runs the scheduler/reload and no-body operations reject supplied JSON", async () => {
  const f = routesFixture();
  try {
    const response = await f.request("/certificates", "POST", acme);
    const { item } = CertificateMutationResponseSchema.parse(await response.json());
    expect((await f.request(`/certificates/${item.id}/renew`, "POST", {})).status).toBe(400);
    expect((await f.request(`/certificates/${item.id}`, "DELETE", {})).status).toBe(400);
    const renewed = await f.request(`/certificates/${item.id}/renew`, "POST");
    expect(renewed.status).toBe(200);
    expect(CertificateMutationResponseSchema.parse(await renewed.json()).item.status).toBe("issued");
    expect(f.reloads()).toBe(1);
  } finally { f.cleanup(); }
});
test("DNS credential routes expose metadata only and enforce validation/ownership for test/update/delete", async () => {
  const f = routesFixture();
  try {
    const response = await f.request("/dns-credentials", "POST", { name: "CF", provider: "cloudflare", apiToken: "never-return-token" });
    expect(response.status).toBe(201);
    const body: unknown = await response.json();
    const credential = DnsCredentialSchema.parse(body);
    expect(JSON.stringify(body)).not.toContain("never-return-token");
    expect((await f.request("/dns-credentials")).status).toBe(200);
    expect((await f.request(`/dns-credentials/${credential.id}`, "PATCH", { name: "CF2", provider: "cloudflare", apiToken: "new-token" })).status).toBe(200);
    f.setActor(viewer);
    expect((await f.request(`/dns-credentials/${credential.id}/test`, "POST")).status).toBe(403);
    f.setActor(admin);
    expect((await f.request(`/dns-credentials/${credential.id}/test`, "POST", {})).status).toBe(400);
    expect((await f.request(`/dns-credentials/${credential.id}`, "DELETE")).status).toBe(204);
    expect((await f.request("/dns-credentials/999/test", "POST")).status).toBe(404);
  } finally { f.cleanup(); }
});
