import { expect, test } from "bun:test";
import { join } from "node:path";
import { GeoipMutationResponseSchema, SettingsMutationResponseSchema, TrustedProxiesMutationResponseSchema } from "@npc/shared";
import { mmdbFixture, securityFixture } from "./testing";
import { validateMmdb } from "./geoip";
import { parseProxyList } from "./trustedProxies";
import { readBounded } from "./download";
import { atomicFile } from "./download";

test("GeoIP current-month 404 falls back, verifies MMDB and activates atomically through engine.apply", async () => {
  const urls: string[] = [], bytes = mmdbFixture();
  const f = await securityFixture((url) => { urls.push(url); return Promise.resolve(url.includes("2026-10") ? new Response(null, { status: 404 }) : new Response(Bun.gzipSync(new Uint8Array(bytes)))); });
  try {
    const admin = await f.admin();
    await admin.request("/settings", "PATCH", { security: { geoip: { enabled: true } } });
    await admin.request("/proxy-hosts", "POST", { ...(await import("../hosts/testing")).proxyInput, geoMode: "deny", geoCountries: ["TW"] });
    const response = await admin.request("/security/geoip/update", "POST"); expect(response.status).toBe(200);
    const result = GeoipMutationResponseSchema.parse(await response.json());
    expect(result.item).toMatchObject({ available: true, enabled: true, edition: "2026-09", updatedAt: f.now().toISOString() }); expect(result.apply.status).toBe("applied");
    const directory = join(f.config.dataDir, "geoip"); expect(f.files.list(directory)).toEqual(["dbip-country-lite.mmdb"]);
    expect(f.files.readFile(join(directory, "dbip-country-lite.mmdb"))).toEqual(bytes);
    const current = f.files.readlink(join(f.config.dataDir, "nginx/current"));
    expect(f.files.readText(join(f.config.dataDir, "nginx", current, "http/01-security.conf"))).toContain("geoip2");
    expect(urls).toEqual(["https://download.db-ip.com/free/dbip-country-lite-2026-10.mmdb.gz", "https://download.db-ip.com/free/dbip-country-lite-2026-09.mmdb.gz"]);
  } finally { f.cleanup(); }
});

test("garbage, wrong edition, marker-only and oversized streams never replace a valid active GeoIP DB", async () => {
  for (const bytes of [Buffer.from("garbage"), mmdbFixture("DBIP-City-Lite"), Buffer.from("abcdef4d61784d696e642e636f6d", "hex"), mmdbFixture().subarray(0, -1)]) expect(() => validateMmdb(bytes)).toThrow();
  let payload = Bun.gzipSync(new Uint8Array(mmdbFixture()));
  const f = await securityFixture(() => Promise.resolve(new Response(payload)));
  try {
    const admin = await f.admin();
    expect((await admin.request("/security/geoip/update", "POST")).status).toBe(200);
    const path = join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"); const before = f.files.readFile(path);
    payload = Bun.gzipSync(Buffer.from("not a database"));
    expect((await admin.request("/security/geoip/update", "POST")).status).toBe(500); expect(f.files.readFile(path)).toEqual(before);
    payload = Bun.gzipSync(Buffer.alloc(20 * 1024 * 1024 + 1));
    expect((await admin.request("/security/geoip/update", "POST")).status).toBe(500); expect(f.files.readFile(path)).toEqual(before);
    expect(f.files.list(join(f.config.dataDir, "geoip"))).toEqual(["dbip-country-lite.mmdb"]);
  } finally { f.cleanup(); }
  const abort = new AbortController();
  const stream = new ReadableStream<Uint8Array>({ start() {} });
  const read = readBounded(stream, 10, abort.signal); abort.abort(); expect(await read.catch(() => "aborted")).toBe("aborted");
});

test("Cloudflare refresh validates both families, preserves good cache on failure and re-renders trusted addresses", async () => {
  let invalid = false;
  const f = await securityFixture((url) => Promise.resolve(new Response(url.endsWith("v4") ? "192.0.2.0/24\r\n" : invalid ? "bad; injected" : "2001:db8::/32\n")));
  try {
    const admin = await f.admin();
    const settings = await admin.request("/settings", "PATCH", { security: { trustedProxies: { manual: [], cloudflare: true } } });
    expect(SettingsMutationResponseSchema.parse(await settings.json()).item.security.trustedProxies.cloudflare).toBe(true);
    const result = TrustedProxiesMutationResponseSchema.parse(await (await admin.request("/security/trusted-proxies/refresh", "POST")).json());
    expect(result.item.cloudflareCount).toBe(2); expect(result.apply.status).toBe("applied");
    const path = join(f.config.dataDir, "trusted-proxies/cloudflare.json"); const before = f.files.readText(path);
    expect(JSON.parse(before) as unknown).toEqual(["192.0.2.0/24", "2001:db8::/32"]);
    invalid = true; expect((await admin.request("/security/trusted-proxies/refresh", "POST")).status).toBe(500); expect(f.files.readText(path)).toBe(before);
    expect(f.files.list(join(f.config.dataDir, "trusted-proxies"))).toEqual(["cloudflare.json"]);
    const current = f.files.readlink(join(f.config.dataDir, "nginx/current"));
    expect(f.files.readText(join(f.config.dataDir, "nginx", current, "http/01-security.conf"))).toContain("set_real_ip_from 2001:db8::/32");
  } finally { f.cleanup(); }
  expect(parseProxyList("192.0.2.0/24\n")).toEqual(["192.0.2.0/24"]);
  for (const text of ["", "192.0.2.1", "0.0.0.0/999", "192.0.2.0/24\n\nbad"]) expect(() => parseProxyList(text)).toThrow();
});

test("downloads reject overlapping activation, oversized responses, revoked users and shutdown without publishing", async () => {
  let resume: (() => void) | undefined;
  let mode: "paused" | "oversized" | "abort" = "paused";
  const gate = new Promise<void>((resolve) => { resume = resolve; });
  const f = await securityFixture(async (_url, init) => {
    expect(init?.redirect).toBe("error"); expect(init?.signal).toBeInstanceOf(AbortSignal);
    if (mode === "oversized") return new Response("", { headers: { "Content-Length": String(20 * 1024 * 1024 + 1) } });
    if (mode === "abort") return new Response(new ReadableStream<Uint8Array>({ start() {} }));
    await gate; return new Response(Bun.gzipSync(new Uint8Array(mmdbFixture())));
  });
  try {
    const admin = await f.admin();
    const active = admin.request("/security/geoip/update", "POST"); await new Promise((resolve) => setTimeout(resolve, 10));
    expect((await admin.request("/security/geoip/update", "POST")).status).toBe(409);
    f.db.execute("UPDATE users SET role = 'viewer' WHERE id = ?", [admin.session.user.id]); resume?.();
    expect((await active).status).toBe(403);
    expect(f.files.exists(join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"))).toBe(false);
    f.db.execute("UPDATE users SET role = 'admin' WHERE id = ?", [admin.session.user.id]);
    mode = "oversized"; expect((await admin.request("/security/geoip/update", "POST")).status).toBe(500);
    mode = "abort"; const stopping = admin.request("/security/geoip/update", "POST");
    await new Promise((resolve) => setTimeout(resolve, 10)); f.areas.security.close(); expect((await stopping).status).toBe(500);
    expect(f.files.exists(join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"))).toBe(false);
  } finally { f.cleanup(); }
});

test("atomic activation preserves original bytes and removes the temporary file when rename fails", async () => {
  const f = await securityFixture();
  try {
    const path = join(f.config.dataDir, "test-cache"); f.files.writeText(path, "previous");
    const files = { ...f.files, rename() { throw new Error("Injected rename failure"); } };
    expect(() => atomicFile(files, path, Buffer.from("new"))).toThrow("Injected rename failure");
    expect(f.files.readText(path)).toBe("previous"); expect(f.files.list(f.config.dataDir).some((name) => name.endsWith(".tmp"))).toBe(false);
  } finally { f.cleanup(); }
});
