import { expect, test } from "bun:test";
import { join } from "node:path";
import { z, CertificateMutationResponseSchema, DnsCredentialSchema } from "@npc/shared";
import { Hono } from "hono";
import { createFileSystem } from "../../adapters/fs";
import * as spawn from "../../adapters/spawn";
import { createCertificatesArea } from "../routes";
import { setupFixture, admin } from "./fixture";

test.skipIf(process.env.NPC_INTEGRATION !== "1")("real lego issues and renews through the area routes against Pebble", async () => {
  const env = z.object({ NPC_TEST_LEGO: z.string().startsWith("/"), NPC_PEBBLE_CA: z.string().startsWith("/") }).parse(process.env);
  const fixture = setupFixture();
  try {
    const reader = createFileSystem({ writable: [], readOnlyFiles: [env.NPC_PEBBLE_CA] });
    fixture.files.writeText(join(fixture.config.dataDir, "pebble-ca.pem"), reader.readText(env.NPC_PEBBLE_CA));
    fixture.settings.write({ directoryUrl: "https://127.0.0.1:14000/dir", caBundlePath: "/data/pebble-ca.pem", profile: "shortlived",
      tosAcceptedAt: new Date().toISOString() });
    let reloads = 0;
    const area = createCertificatesArea({ db: fixture.db, files: fixture.files, spawn, secrets: fixture.secrets,
      logger: fixture.logger, now: () => new Date(), legoBinary: env.NPC_TEST_LEGO, dataDir: fixture.config.dataDir,
      reload: () => { reloads++; return Promise.resolve(true); } });
    const app = new Hono();
    area.registerRoutes(app, () => async (c, next) => { c.set("principal", admin); await next(); });
    const domains = ["npc-pebble.example.test", "www.npc-pebble.example.test"];
    const response = await app.request("/api/v1/certificates", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "acme", name: "Pebble", challenge: "http-01", domainNames: domains }) });
    const issued = CertificateMutationResponseSchema.parse(await response.json());
    expect(response.status).toBe(201);
    expect(issued.item.lastError).toBeNull();
    expect(issued.item.status).toBe("issued");
    expect([...issued.item.domainNames].sort()).toEqual([...domains].sort());
    expect(issued.item.issuer).toContain("Pebble");
    const paths = area.lookup.pathsFor(issued.item.id);
    expect(paths).toBeDefined();
    if (!paths) throw new Error("Missing installed paths");
    expect(fixture.files.exists(paths.fullchain, "file")).toBe(true);
    expect(fixture.files.exists(join(fixture.config.dataDir, "certs", String(issued.item.id), "chain.pem"), "file")).toBe(true);
    expect(fixture.files.mode(paths.key)).toBe(0o600);
    expect(fixture.files.mode(paths.fullchain)).toBe(0o600);
    const renewal = await app.request(`/api/v1/certificates/${issued.item.id}/renew`, { method: "POST" });
    const renewed = CertificateMutationResponseSchema.parse(await renewal.json());
    expect(renewal.status).toBe(200);
    expect(renewed.item.lastError).toBeNull();
    expect(renewed.item.status).toBe("issued");
    expect(renewed.item.fingerprintSha256).not.toBe(issued.item.fingerprintSha256);
    expect(renewed.item.renewedAt).not.toBeNull();
    expect(fixture.files.list(join(fixture.config.dataDir, "acme", "certificates"))
      .filter((name) => name.endsWith(".crt") && !name.endsWith(".issuer.crt"))).toEqual(["npc-pebble.example.test.crt"]);
    expect(reloads).toBe(1);
    console.info(JSON.stringify({ status: renewed.item.status, sans: renewed.item.domainNames, issuer: renewed.item.issuer,
      privateKeyMode: fixture.files.mode(paths.key).toString(8), renewed: true }));
  } finally { fixture.cleanup(); }
}, 120_000);

test.skipIf(process.env.NPC_INTEGRATION !== "1")("real lego issues DNS-01 apex and wildcard through the area routes and cleans Cloudflare records", async () => {
  const env = z.object({ NPC_TEST_LEGO: z.string().startsWith("/"), NPC_PEBBLE_CA: z.string().startsWith("/") }).parse(process.env);
  const fixture = setupFixture();
  try {
    const reader = createFileSystem({ writable: [], readOnlyFiles: [env.NPC_PEBBLE_CA] });
    fixture.files.writeText(join(fixture.config.dataDir, "pebble-ca.pem"), reader.readText(env.NPC_PEBBLE_CA));
    fixture.settings.write({ directoryUrl: "https://127.0.0.1:14000/dir", caBundlePath: "/data/pebble-ca.pem", profile: "shortlived",
      tosAcceptedAt: new Date().toISOString() });
    const token = "fake-cloudflare-token-pebble-only";
    const zoneId = "a".repeat(32);
    const CreateSchema = z.strictObject({ type: z.literal("TXT"), name: z.literal("_acme-challenge.npc-dns.example.test"),
      content: z.string().regex(/^"[A-Za-z0-9_-]{43}"$/), ttl: z.literal(120) });
    const creates: z.infer<typeof CreateSchema>[] = [];
    const deletes: string[] = [];
    const records = new Set<string>();
    const cloudflareFetch: typeof fetch = Object.assign((input: string | URL | Request, options?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : input);
      expect(url.origin).toBe("https://api.cloudflare.com");
      expect(new Headers(options?.headers).get("Authorization")).toBe(`Bearer ${token}`);
      const ok = (result: unknown) => Promise.resolve(Response.json({ success: true, errors: [], messages: [], result }));
      if (options?.method === "GET" && url.pathname === "/client/v4/zones") {
        return ok(url.searchParams.get("name") === "example.test" ? [{ id: zoneId, name: "example.test" }] : []);
      }
      if (options?.method === "POST" && url.pathname === `/client/v4/zones/${zoneId}/dns_records`) {
        creates.push(CreateSchema.parse(JSON.parse(z.string().parse(options.body)) as unknown));
        const id = creates.length.toString(16).padStart(32, "0"); records.add(id);
        return ok({ id });
      }
      if (options?.method === "DELETE" && url.pathname.startsWith(`/client/v4/zones/${zoneId}/dns_records/`)) {
        const id = url.pathname.split("/").at(-1) ?? "";
        expect(records.delete(id)).toBe(true); deletes.push(id); return ok({ id });
      }
      throw new Error("Unexpected fake Cloudflare request");
    }, { preconnect: fetch.preconnect });
    const area = createCertificatesArea({ db: fixture.db, files: fixture.files, spawn, secrets: fixture.secrets,
      logger: fixture.logger, now: () => new Date(), legoBinary: env.NPC_TEST_LEGO, dataDir: fixture.config.dataDir,
      cloudflareFetch, reload: () => Promise.resolve(true) });
    const app = new Hono();
    area.registerRoutes(app, () => async (c, next) => { c.set("principal", admin); await next(); });
    const credentialResponse = await app.request("/api/v1/dns-credentials", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Pebble fake Cloudflare", provider: "cloudflare", apiToken: token }) });
    expect(credentialResponse.status).toBe(201);
    const credential = DnsCredentialSchema.parse(await credentialResponse.json());
    const domains = ["npc-dns.example.test", "*.npc-dns.example.test"];
    const response = await app.request("/api/v1/certificates", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "acme", name: "Pebble DNS", challenge: "dns-01", domainNames: domains, dnsCredentialId: credential.id }) });
    const issued = CertificateMutationResponseSchema.parse(await response.json());
    expect(response.status).toBe(201);
    expect(issued.item.lastError).toBeNull();
    expect(issued.item.status).toBe("issued");
    expect([...issued.item.domainNames].sort()).toEqual([...domains].sort());
    expect(issued.item.issuer).toContain("Pebble");
    expect(creates).toHaveLength(2);
    expect(new Set(creates.map((record) => record.content)).size).toBe(2);
    expect(deletes).toHaveLength(2);
    expect(records.size).toBe(0);
    expect(JSON.stringify(issued)).not.toContain(token);
    expect(fixture.logs.join(" ")).not.toContain(token);
  } finally { fixture.cleanup(); }
}, 120_000);
