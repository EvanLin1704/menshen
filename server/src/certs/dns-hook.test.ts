import { expect, test } from "bun:test";
import type { Hono } from "hono";
import { startDnsHook } from "./dns-hook";
import { CloudflareError } from "./cloudflare";
import type { CloudflareClient } from "./cloudflare";
import type { AdminBind, ServerAdapter } from "../adapters/serve";

const fqdn = "_acme-challenge.example.test.";
const value = "a".repeat(43);
const second = "b".repeat(43);
function fixture(client?: CloudflareClient) {
  let app: Hono | undefined;
  let bind: AdminBind | undefined;
  let closed = false;
  const created: { fqdn: string; value: string; zoneId: string; recordId: string }[] = [];
  const deleted: string[] = [];
  const serve: ServerAdapter = { startAdminServer(application, options) {
    app = application; bind = options;
    return { port: 12345, stop() { closed = true; return Promise.resolve(); } };
  } };
  const cloudflare: CloudflareClient = client ?? {
    present(fqdn, value) {
      const record = { fqdn, value, zoneId: "zone", recordId: `own-${created.length}` };
      created.push(record); return Promise.resolve(record);
    },
    remove(zoneId, recordId) { expect(zoneId).toBe("zone"); deleted.push(recordId); return Promise.resolve(); },
  };
  const hook = startDnsHook(["example.test", "*.example.test"], cloudflare, serve);
  const auth = `Basic ${Buffer.from(`${hook.username}:${hook.password}`).toString("base64")}`;
  const request = (path: string, body: unknown = { fqdn, value }, options: RequestInit = {}) => {
    if (!app) throw new Error("Missing hook app");
    return app.request(path, { method: "POST", headers: { Authorization: auth, "Content-Type": "application/json" },
      body: JSON.stringify(body), ...options });
  };
  return { hook, request, created, deleted, get bind() { return bind; }, get closed() { return closed; } };
}

test("DNS hook uses loopback port zero, fresh random credentials, and rejects missing/wrong Basic auth", async () => {
  const f = fixture(); const other = fixture();
  try {
    expect(f.bind).toEqual({ hostname: "127.0.0.1", port: 0 });
    expect(f.hook.endpoint).toBe("http://127.0.0.1:12345");
    expect(f.hook.username).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(f.hook.password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(f.hook.username).not.toBe(other.hook.username);
    expect(f.hook.password).not.toBe(other.hook.password);
    for (const authorization of ["", "Basic bad", `Basic ${Buffer.from(`${f.hook.username}:${"x".repeat(43)}`).toString("base64")}`]) {
      const response = await f.request("/present", undefined, { headers: { Authorization: authorization, "Content-Type": "application/json" } });
      expect(response.status).toBe(401);
      expect(await response.text()).toBe("Unauthorized");
    }
    expect(f.created).toHaveLength(0);
  } finally { await f.hook.stop(); await other.hook.stop(); }
});

test("DNS hook validates only run FQDNs and exact TXT values with a strict bounded JSON body", async () => {
  const f = fixture();
  try {
    for (const body of [{ fqdn: "_acme-challenge.foreign.test.", value }, { fqdn: "_acme-challenge.sub.example.test.", value },
      { fqdn: "_acme-challenge.example.test", value }, { fqdn: "_acme-challenge.*.example.test.", value },
      { fqdn, value: value + "a" }, { fqdn, value: value.slice(1) }, { fqdn, value: "!".repeat(43) },
      { fqdn, value: value + "\n" }, { fqdn, value: value + "\r\n" },
      { fqdn, value, extra: true }, { fqdn: 1, value }, null]) {
      expect((await f.request("/present", body)).status).toBe(400);
    }
    expect((await f.request("/present", undefined, { body: "{" })).status).toBe(400);
    expect((await f.request("/present", undefined, { headers: {
      Authorization: `Basic ${Buffer.from(`${f.hook.username}:${f.hook.password}`).toString("base64")}`, "Content-Type": "text/plain",
    } })).status).toBe(400);
    expect((await f.request("/present", { fqdn, value }, { headers: {} })).status).toBe(401);
    expect((await f.request("/present", undefined, { body: JSON.stringify({ fqdn, value, padding: "x".repeat(4096) }) })).status).toBe(413);
    const stream = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new Uint8Array(4097)); controller.close(); } });
    expect((await f.request("/present", undefined, { body: stream })).status).toBe(413);
    expect(f.created).toHaveLength(0);
    expect(f.deleted).toHaveLength(0);
  } finally { await f.hook.stop(); }
});

test("DNS hook rejects other paths and methods without Cloudflare calls", async () => {
  const f = fixture();
  try {
    for (const path of ["/", "/other", "/present/", "/cleanup/foreign"]) expect((await f.request(path)).status).toBe(404);
    for (const method of ["GET", "PUT", "DELETE", "OPTIONS"]) {
      expect((await f.request("/present", undefined, { method, body: null })).status).toBe(405);
    }
    expect(f.created).toHaveLength(0);
  } finally { await f.hook.stop(); }
});

test("DNS hook keeps apex and wildcard values together and cleanup deletes only its own matching record", async () => {
  const f = fixture();
  try {
    const responses = await Promise.all([f.request("/present", { fqdn: fqdn.toUpperCase(), value }),
      f.request("/present", { fqdn, value: second }), f.request("/present")]);
    for (const response of responses) { expect(response.status).toBe(200); expect(await response.text()).toBe("ok"); }
    expect(f.created.map((record) => record.value)).toEqual([value, second]);
    expect((await f.request("/cleanup", { fqdn, value: "z".repeat(43) })).status).toBe(200);
    expect(f.deleted).toEqual([]);
    expect((await f.request("/cleanup")).status).toBe(200);
    expect((await f.request("/cleanup")).status).toBe(200);
    expect(f.deleted).toEqual(["own-0"]);
    await f.hook.stop();
    expect(f.closed).toBe(true);
    expect(f.deleted).toEqual(["own-0", "own-1"]);
    await f.hook.stop();
    expect(f.deleted).toHaveLength(2);
  } finally { await f.hook.stop(); }
});

test("DNS hook returns safe API errors, retries failed cleanup on stop and continues after a leftover delete fails", async () => {
  const attempts: string[] = [];
  let creates = 0;
  const message = "Cloudflare: 10000 Authentication error.";
  const f = fixture({
    present() { return Promise.resolve({ zoneId: "zone", recordId: `own-${creates++}` }); },
    remove(_zoneId, recordId) { attempts.push(recordId); return recordId === "own-0" ? Promise.reject(new CloudflareError(message)) : Promise.resolve(); },
  });
  try {
    await f.request("/present"); await f.request("/present", { fqdn, value: second });
    const failed = await f.request("/cleanup");
    expect(failed.status).toBe(500);
    expect(await failed.text()).toBe(message);
    await f.hook.stop();
    expect(attempts).toEqual(["own-0", "own-0", "own-1"]);
  } finally { await f.hook.stop(); }
  const unsafe = fixture({ present() { throw new Error("raw secret error"); }, remove() { return Promise.resolve(); } });
  try { expect(await (await unsafe.request("/present")).text()).toBe("DNS challenge failed"); }
  finally { await unsafe.hook.stop(); }
  const passwordError = fixture({ present() { throw new CloudflareError(`Cloudflare: ${passwordError.hook.password}`); }, remove() { return Promise.resolve(); } });
  try { expect(await (await passwordError.request("/present")).text()).toBe("Cloudflare: [REDACTED]"); }
  finally { await passwordError.hook.stop(); }
});

test("DNS hook stop waits for an in-flight present then deletes its leftover", async () => {
  const entered = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<{ zoneId: string; recordId: string }>();
  const removed: string[] = [];
  const f = fixture({ present() { entered.resolve(); return finish.promise; },
    remove(_zone, id) { removed.push(id); return Promise.resolve(); } });
  const pending = f.request("/present");
  await entered.promise;
  const stop = f.hook.stop();
  finish.resolve({ zoneId: "zone", recordId: "late-own-record" });
  await pending; await stop;
  expect(removed).toEqual(["late-own-record"]);
});

test("DNS hook serves authenticated requests on a real ephemeral loopback listener", async () => {
  const hook = startDnsHook(["example.test"], {
    present() { return Promise.resolve({ zoneId: "zone", recordId: "own" }); }, remove() { return Promise.resolve(); },
  });
  try {
    const url = new URL(hook.endpoint);
    expect(url.hostname).toBe("127.0.0.1"); expect(Number(url.port)).toBeGreaterThan(0);
    const response = await fetch(`${hook.endpoint}/present`, { method: "POST", headers: {
      Authorization: `Basic ${Buffer.from(`${hook.username}:${hook.password}`).toString("base64")}`, "Content-Type": "application/json",
    }, body: JSON.stringify({ fqdn, value }) });
    expect(response.status).toBe(200); expect(await response.text()).toBe("ok");
  } finally { await hook.stop(); }
});
