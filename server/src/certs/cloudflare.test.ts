import { expect, test } from "bun:test";
import { z } from "@npc/shared";
import { createCloudflareClient } from "./cloudflare";

const token = 'private"cloudflare\\token';
const zoneId = "a".repeat(32);
const recordId = "b".repeat(32);
const value = "X".repeat(43);
const fqdn = "_acme-challenge.a.b.example.com.";
const ok = (result: unknown) => Response.json({ success: true, errors: [], messages: [], result });
const fetcher = (handler: (input: string | URL | Request, init?: RequestInit) => Response | Promise<Response>): typeof fetch =>
  Object.assign((input: string | URL | Request, init?: RequestInit) => Promise.resolve(handler(input, init)), { preconnect: fetch.preconnect });

test("Cloudflare finds zones longest first, caches per run, creates quoted TXT at TTL 120 and deletes by ID", async () => {
  const paths: string[] = [];
  const client = createCloudflareClient(token, fetcher((input, init) => {
    const url = new URL(input instanceof Request ? input.url : input); paths.push(url.pathname + url.search);
    expect(url.origin).toBe("https://api.cloudflare.com");
    expect(init?.headers).toEqual({ Authorization: `Bearer ${token}`, ...(init?.method === "POST" ? { "Content-Type": "application/json" } : {}) });
    expect(init?.redirect).toBe("error");
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    expect(init?.signal?.aborted).toBe(false);
    if (init?.method === "GET") return ok(url.searchParams.get("name") === "example.com" ? [{ id: zoneId, name: "example.com", status: "active" }] : []);
    if (init?.method === "POST") {
      expect(JSON.parse(z.string().parse(init.body)) as unknown).toEqual({ type: "TXT", name: fqdn.slice(0, -1), content: `"${value}"`, ttl: 120 });
      return ok({ id: recordId, type: "TXT", content: `"${value}"` });
    }
    expect(init?.method).toBe("DELETE");
    expect(init?.body).toBeUndefined();
    return ok({ id: recordId });
  }));
  const record = await client.present(fqdn.toUpperCase(), value);
  expect(record).toEqual({ zoneId, recordId });
  await client.present(fqdn, value);
  await client.remove(record.zoneId, record.recordId);
  expect(paths).toEqual([
    "/client/v4/zones?name=a.b.example.com&status=active", "/client/v4/zones?name=b.example.com&status=active",
    "/client/v4/zones?name=example.com&status=active", `/client/v4/zones/${zoneId}/dns_records`,
    `/client/v4/zones/${zoneId}/dns_records`, `/client/v4/zones/${zoneId}/dns_records/${recordId}`,
  ]);
  await Promise.resolve(expect(client.remove("../foreign", recordId)).rejects.toThrow());
  expect(paths).toHaveLength(6);
});

test("Cloudflare uses the first visible zone and stops searching at two labels", async () => {
  const candidates: string[] = [];
  const first = createCloudflareClient(token, fetcher((input, init) => {
    if (init?.method === "POST") return ok({ id: recordId });
    const name = new URL(input instanceof Request ? input.url : input).searchParams.get("name") ?? "";
    candidates.push(name); return ok([{ id: zoneId, name }]);
  }));
  await first.present(fqdn, value);
  expect(candidates).toEqual(["a.b.example.com"]);
  candidates.length = 0;
  const missing = createCloudflareClient(token, fetcher((input) => {
    candidates.push(new URL(input instanceof Request ? input.url : input).searchParams.get("name") ?? ""); return ok([]);
  }));
  await Promise.resolve(expect(missing.present(fqdn, value)).rejects.toThrow(`Cloudflare: no zone for ${fqdn.slice(0, -1)} visible to this token`));
  expect(candidates).toEqual(["a.b.example.com", "b.example.com", "example.com"]);
});

test("Cloudflare errors are bounded, control-free and redact token variants without echoing bodies or network errors", async () => {
  const errors = [{ code: 10000, message: `Authentication\n error ${token} ${encodeURIComponent(token)} ${JSON.stringify(token).slice(1, -1)} ${"x".repeat(400)}` }];
  const client = createCloudflareClient(token, fetcher(() => Response.json({ success: false, errors, result: null }, { status: 403 })));
  try { await client.present(fqdn, value); throw new Error("Expected rejection"); }
  catch (error) {
    expect(error).toBeInstanceOf(Error);
    const message = error instanceof Error ? error.message : "";
    expect(message).toStartWith("Cloudflare: 10000 Authentication error");
    expect(message).not.toMatch(/[\p{Cc}\p{Cf}]/u);
    expect(message).not.toContain(token);
    expect(message).not.toContain(encodeURIComponent(token));
    expect(message).not.toContain(JSON.stringify(token).slice(1, -1));
    expect(message.length).toBeLessThanOrEqual(212);
  }
  const throws = createCloudflareClient(token, fetcher(() => { throw new Error(`network ${token}`); }));
  await Promise.resolve(expect(throws.present(fqdn, value)).rejects.toThrow("Cloudflare: API request failed or timed out"));
});

test("Cloudflare bounds streamed and declared responses, cancels readers and rejects malformed schemas", async () => {
  let cancelled = false;
  const streamed = () => new Response(new ReadableStream<Uint8Array>({
    pull(controller) { controller.enqueue(new Uint8Array(32769)); }, cancel() { cancelled = true; },
  }));
  for (const response of [streamed(), new Response("{}", { headers: { "Content-Length": "70000" } }),
    new Response("bad JSON"), Response.json({ success: "true", errors: [], result: [] }),
    Response.json({ success: true, errors: "none", result: [] }),
    ok([{ id: "../zone", name: "example.com" }]), new Response(null)]) {
    const client = createCloudflareClient(token, fetcher(() => response));
    await Promise.resolve(expect(client.present(fqdn, value)).rejects.toThrow("Cloudflare:"));
  }
  expect(cancelled).toBe(true);
});

test("Cloudflare tolerates new envelope and error fields and still surfaces the error text", async () => {
  const client = createCloudflareClient(token, fetcher((input, init) => {
    if (init?.method === "GET") return Response.json({ success: true, errors: [], messages: [], result: [{ id: zoneId, name: "example.com" }],
      result_info: { page: 1 }, added_later: { any: "shape" } });
    return Response.json({ success: false, messages: [], result: null, errors: [{ code: 81058, message: "An identical record already exists.",
      documentation_url: "https://developers.cloudflare.com/", source: { pointer: "/content" } }] }, { status: 400 });
  }));
  await Promise.resolve(expect(client.present(fqdn, value)).rejects.toThrow("Cloudflare: 81058 An identical record already exists."));
  const html = createCloudflareClient(token, fetcher(() => new Response("<html>blocked</html>", { status: 403 })));
  await Promise.resolve(expect(html.present(fqdn, value)).rejects.toThrow("Cloudflare: API request failed (HTTP 403)"));
});
