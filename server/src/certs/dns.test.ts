import { expect, test } from "bun:test";
import { testCloudflareToken } from "./dns";
import { acme, setupFixture, admin, operator, viewer } from "./testing/fixture";

test("DNS credentials are sealed with domain binding, write-only and guarded by ownership/reference checks", async () => {
  const f = setupFixture();
  try {
    const token = "test-private-cloudflare-token";
    const item = f.dns.create({ name: "DNS", provider: "cloudflare", apiToken: token }, operator);
    expect(JSON.stringify(item)).not.toContain(token);
    expect(JSON.stringify(f.dns.list({}, viewer))).not.toContain(token);
    const raw = f.db.query("SELECT secret_enc FROM dns_credentials WHERE id = ?", [item.id])[0]?.secret_enc;
    expect(raw).not.toBe(token);
    expect(f.dns.token(item.id)).toBe(token);
    expect(() => f.secrets.open(String(raw), "wrong-context")).toThrow();
    expect(() => f.dns.update(item.id, { name: "bad", provider: "cloudflare", apiToken: "new-token" }, { ...operator, userId: 9 })).toThrow("ownership");
    expect(() => f.dns.remove(item.id, viewer)).toThrow("ownership");
    await f.service.request({ ...acme, challenge: "dns-01", dnsCredentialId: item.id }, operator);
    expect(() => f.dns.remove(item.id, operator)).toThrow("used");
    f.dns.update(item.id, { name: "Updated", provider: "cloudflare", apiToken: "new-token" }, admin);
    expect(f.dns.token(item.id)).toBe("new-token");
    const second = f.dns.create({ name: "Unused", provider: "cloudflare", apiToken: "token" }, admin);
    f.dns.remove(second.id, admin);
    expect(() => f.dns.get(second.id, admin)).toThrow("not found");
  } finally { f.cleanup(); }
});
test("Cloudflare token verification uses fixed HTTPS GET, env-free bearer header, 10s signal and bounded safe results", async () => {
  const token = "test-cloudflare-token";
  const fetcher: typeof fetch = Object.assign((input: string | URL | Request, options?: RequestInit) => {
    expect(input).toBe("https://api.cloudflare.com/client/v4/user/tokens/verify");
    expect(options?.method).toBe("GET");
    expect(options?.headers).toEqual({ Authorization: `Bearer ${token}` });
    expect(options?.redirect).toBe("error");
    expect(options?.signal).toBeInstanceOf(AbortSignal);
    return Promise.resolve(Response.json({ success: true, result: { status: "active" }, ignored: "field" }));
  }, { preconnect: fetch.preconnect });
  expect(await testCloudflareToken(token, fetcher)).toEqual({ success: true, message: "Cloudflare token is active" });
  for (const response of [Response.json({ success: false, errors: [{ message: token }] }, { status: 401 }),
    Response.json({ success: true, result: { status: "disabled" } }), new Response("x".repeat(70000)), new Response("invalid JSON")]) {
    const fail: typeof fetch = Object.assign(() => Promise.resolve(response), { preconnect: fetch.preconnect });
    const result = await testCloudflareToken(token, fail);
    expect(result.success).toBe(false);
    expect(result.message).not.toContain(token);
  }
  const throws: typeof fetch = Object.assign(() => Promise.reject(new Error(`timeout ${token}`)), { preconnect: fetch.preconnect });
  expect((await testCloudflareToken(token, throws)).message).not.toContain(token);
});
