/* eslint-disable @typescript-eslint/await-thenable -- Bun asynchronous rejects matchers are awaited; the installed matcher declarations return void. */
import { expect, test } from "bun:test";
import { createRequester, publicAddress, SourceError } from "./request";
import { urls } from "./sources";

test("request bounds enforce JSON/HTML/OSV caps, HEAD metadata and redirect/error/unsolicited 304 rejection", async () => {
  for (const [format, limit] of [["json", 2 * 1024 * 1024], ["html", 1024 * 1024], ["osv", 4 * 1024 * 1024]] as const) {
    let cancelled = false;
    const request = createRequester(() => Promise.resolve(new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array(limit + 1)); }, cancel() { cancelled = true; },
    }))));
    await expect(request({ url: urls.nginx, format, signal: new AbortController().signal })).rejects.toThrow(); expect(cancelled).toBe(true);
  }
  for (const status of [301, 302, 304, 403, 500]) {
    const request = createRequester(() => Promise.resolve(new Response(null, { status })));
    await expect(request({ url: urls.nginx, format: "html", signal: new AbortController().signal })).rejects.toThrow();
  }
  const request = createRequester((_url, init) => { expect(init?.method).toBe("HEAD"); return Promise.resolve(new Response(null,
    { headers: { "last-modified": "Fri, 30 Oct 2026 00:00:00 GMT", "content-length": "100000000" } })); });
  expect((await request({ url: "https://download.db-ip.com/free/dbip-country-lite-2026-10.mmdb.gz", format: "head", signal: new AbortController().signal })).bytes?.toString()).toContain("lastModified");
});
test("HTTP failures carry only safe metadata, and quota delays honour reset/Retry-After with one-minute and one-hour bounds", async () => {
  const now = Date.parse("2026-10-30T12:00:00Z");
  const input = { url: urls.nginx, format: "json" as const, signal: new AbortController().signal };
  for (const [status, headers, expected] of [
    [403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(now / 1000 + 900) }, 900000],
    [429, { "retry-after": "120" }, 120000],
    [429, { "retry-after": "0" }, 60000],
    [403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(now / 1000 - 60) }, 60000],
    [429, { "retry-after": "7200" }, 3600000],
    [429, { "retry-after": "Fri, 30 Oct 2026 12:05:00 GMT" }, 300000],
    [403, { "x-ratelimit-remaining": "0" }, 60000],
    [429, { "retry-after": "secret-invalid", "x-ratelimit-reset": String(now / 1000 + 600) }, 600000],
  ] as const) {
    const request = createRequester(() => Promise.resolve(new Response("secret body", { status, headers })), undefined, { now: () => now });
    await expect(request(input)).rejects.toMatchObject({ kind: "http", status, rateLimited: true, retryAfterMs: expected });
  }
  for (const status of [403, 429, 500]) {
    const request = createRequester(() => Promise.resolve(new Response("secret body", { status })));
    const error: unknown = await request(input).catch((error: unknown) => error);
    expect(error).toBeInstanceOf(SourceError); expect(error).toMatchObject({ kind: "http", status });
    expect((error as SourceError).rateLimited).toBeUndefined(); expect((error as SourceError).message).toBe("Source http failure");
  }
});
test("fake fetch/DNS/body failures, JSON validation, short injected timeout and cancellation are classified without upstream text", async () => {
  const input = { url: urls.nginx, format: "json" as const, signal: new AbortController().signal };
  const network = createRequester(() => Promise.reject(new Error("https://secret.test/?token=secret header body")));
  await expect(network(input)).rejects.toMatchObject({ kind: "network", message: "Source network failure" });
  const dns = createRequester(() => { throw new Error("must not fetch"); }, () => Promise.reject(new Error("secret DNS")));
  await expect(dns({ ...input, manifest: true })).rejects.toMatchObject({ kind: "network" });
  const stream = createRequester(() => Promise.resolve(new Response(new ReadableStream({ start(controller) { controller.error(new Error("secret stream")); } }))));
  await expect(stream(input)).rejects.toMatchObject({ kind: "network" });
  for (const body of ["invalid secret JSON", "{", "\ufffd"]) {
    await expect(createRequester(() => Promise.resolve(new Response(body)))(input)).rejects.toMatchObject({ kind: "validation", message: "Source validation failure" });
  }
  const timeout = createRequester(() => new Promise<Response>(() => {}), undefined, { timeoutMs: 5 });
  await expect(timeout(input)).rejects.toMatchObject({ kind: "timeout", message: "Source timeout failure" });
  const abort = new AbortController(), pending = createRequester(() => new Promise<Response>(() => {}))({ ...input, signal: abort.signal });
  abort.abort(new Error("secret cancellation"));
  await expect(pending).rejects.toMatchObject({ kind: "cancelled", message: "Source cancelled failure" });
  const cached = createRequester(() => Promise.resolve(new Response(null, { status: 304 })));
  expect(await cached({ ...input, etag: '"known"' })).toEqual({ bytes: null, etag: '"known"', lastModified: null });
  await expect(cached(input)).rejects.toMatchObject({ kind: "http", status: 304 });
});
test("manifest DNS rejects every unsafe answer including mapped IPv4, pins the public address and keeps TLS identity", async () => {
  for (const value of ["127.0.0.1", "0.0.0.0", "10.1.2.3", "100.64.1.2", "172.16.0.1", "192.168.0.1", "169.254.169.254", "224.0.0.1",
    "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "fe80::1", "fc00::1", "2001:db8::1", "2002:7f00:1::1", "64:ff9b::7f00:1", "garbage"]) expect(publicAddress(value)).toBe(false);
  for (const value of ["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"]) expect(publicAddress(value)).toBe(true);
  let calls = 0;
  const fake = (url: string, init?: RequestInit) => {
    calls++; expect(url).toBe("https://93.184.216.34/feed.json"); expect(new Headers(init?.headers).get("Host")).toBe("example.com");
    expect(init).toMatchObject({ redirect: "error", proxy: false, keepalive: false, tls: { serverName: "example.com", rejectUnauthorized: true } });
    return Promise.resolve(Response.json({ version: "1.0.0", url: "https://example.com/releases/1", notes: "ok" }));
  };
  const input = { url: "https://example.com/feed.json", format: "json" as const, signal: new AbortController().signal, manifest: true };
  for (const answers of [[], [{ address: "127.0.0.1", family: 4 }], [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.1", family: 4 }]]) {
    await expect(createRequester(fake, () => Promise.resolve(answers))(input)).rejects.toThrow();
  }
  expect(calls).toBe(0);
  await createRequester(fake, () => Promise.resolve([{ address: "93.184.216.34", family: 4 }]))(input); expect(calls).toBe(1);
  for (const url of ["http://example.com/feed", "https://127.0.0.1/feed", "https://example.com:444/feed", "https://user:secret@example.com/feed"]) {
    await expect(createRequester(fake)({ ...input, url })).rejects.toThrow();
  }
});
test("abort cancels hung DNS, fake fetch and a stalled response stream without waiting on their promises", async () => {
  for (const stage of ["dns", "fetch", "body"]) {
    const abort = new AbortController();
    const request = createRequester(() => stage === "fetch" ? new Promise<Response>(() => {}) : Promise.resolve(new Response(new ReadableStream<Uint8Array>())),
      () => stage === "dns" ? new Promise(() => {}) : Promise.resolve([{ address: "8.8.8.8", family: 4 }]));
    const promise = request({ url: "https://example.com/feed", format: "json", manifest: true, signal: abort.signal });
    await Promise.resolve(); abort.abort();
    const start = performance.now(); await expect(promise).rejects.toThrow(); expect(performance.now() - start).toBeLessThan(100);
  }
});
