import { expect, test } from "bun:test";
import { Hono } from "hono";
import { ApiErrorCode, ApiErrorSchema, LiveSnapshotSchema, LiveTickSchema } from "@npc/shared";
import type { AuthGuard } from "../auth";
import { ApiError } from "../hosts/http";
import { wiredFixture } from "../hosts/testing";
import type { LiveMessage } from "./feed";
import { registerLive, LIVE_STREAM_LIFETIME_MS } from "./routes";
import { Clock, flush, NOW } from "./testing";

const snapshot: LiveMessage = { event: "snapshot", data: { at: new Date(NOW).toISOString(), available: true, geoip: false, countries: [], events: [] } };
const tick: LiveMessage = { event: "tick", data: { at: new Date(NOW).toISOString(), available: true, countries: [], events: [], dropped: 0 } };
const guard: AuthGuard = () => (_c, next) => next();
function fixture() {
  const clock = new Clock(), listeners = new Set<(message: LiveMessage) => void>();
  let unsubscribed = 0;
  const feed = { subscribe(listener: (message: LiveMessage) => void) {
    listeners.add(listener); listener(snapshot);
    return () => { listeners.delete(listener); unsubscribed++; };
  } };
  const app = new Hono();
  app.onError((error, c) => {
    if (error instanceof ApiError) return c.json(ApiErrorSchema.parse({ error: { code: error.code, message: error.message } }), error.status);
    return c.json({ error: "test failure" }, 500);
  });
  registerLive(app, feed, guard, { clock });
  return { app, feed, clock, listeners, unsubscribed: () => unsubscribed };
}
async function chunk(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<string> {
  const result = await reader.read(); expect(result.done).toBe(false); return new TextDecoder().decode(result.value);
}
function validateFrames(text: string) {
  let frames = 0;
  for (const frame of text.split("\n\n")) {
    const data = frame.split("\n").find(line => line.startsWith("data: "))?.slice(6);
    if (!data) continue;
    const schema = frame.includes("event: snapshot") ? LiveSnapshotSchema : LiveTickSchema;
    schema.parse(JSON.parse(data) as unknown); frames++;
  }
  return frames;
}

test("viewer connects on the versioned API path, unauthenticated gets 401, no unversioned alias, logout rejects reconnect", async () => {
  const f = await wiredFixture();
  try {
    const admin = await f.admin();
    expect((await admin.request("/users", "POST", { email: "viewer@example.test", name: "Viewer", role: "viewer", password: "viewer-password-123" })).status).toBe(201);
    const viewer = await f.identity("viewer@example.test", "viewer-password-123");
    expect((await f.app.request("/api/security/live", { headers: { Cookie: viewer.cookie } })).status).toBe(404);
    for (const path of ["/api/v1/security/live"]) {
      expect((await f.app.request(path)).status).toBe(401);
      const controller = new AbortController();
      const response = await f.app.request(path, { headers: { Cookie: viewer.cookie }, signal: controller.signal });
      expect(response.status).toBe(200); expect(response.headers.get("Content-Type")).toBe("text/event-stream");
      expect(response.headers.get("Cache-Control")).toBe("no-store"); expect(response.headers.get("X-Accel-Buffering")).toBe("no");
      const reader = response.body!.getReader(); expect(await chunk(reader)).toBe("retry: 3000\n\n");
      controller.abort(); await reader.cancel();
    }
    expect((await viewer.request("/auth/logout", "POST")).status).toBe(204);
    expect((await f.app.request("/api/v1/security/live", { headers: { Cookie: viewer.cookie } })).status).toBe(401);
  } finally { f.areas.live.stop(); f.cleanup(); }
});

test("only eight process-wide streams across registrations; ninth rate limited; abort/cancel releases capacity", async () => {
  const f = fixture(), other = new Hono(), responses: Response[] = [];
  registerLive(other, f.feed, guard, { clock: f.clock });
  try {
    for (let i = 0; i < 8; i++) { const response = await (i % 2 ? other : f.app).request("/security/live"); expect(response.status).toBe(200); responses.push(response); }
    const denied = await f.app.request("/security/live"); expect(denied.status).toBe(429);
    expect(ApiErrorSchema.parse(await denied.json()).error.code).toBe(ApiErrorCode.RateLimited);
    await responses[0]!.body!.cancel(); await flush(); expect(f.unsubscribed()).toBe(1);
    const controller = new AbortController();
    const replacement = await f.app.request("/security/live", { signal: controller.signal }); responses.push(replacement); expect(replacement.status).toBe(200);
    controller.abort(); await flush(); expect(f.unsubscribed()).toBe(2);
  } finally { for (const response of responses) await response.body?.cancel(); await flush(); }
  expect(f.listeners.size).toBe(0); expect(f.clock.pending.size).toBe(0);
});

test("snapshot and tick frames validate, retry sent once, five minute lifetime closes and unsubscribes", async () => {
  const f = fixture(), response = await f.app.request("/security/live"), reader = response.body!.getReader();
  try {
    let output = await chunk(reader); output += await chunk(reader);
    for (const listener of f.listeners) listener(tick); output += await chunk(reader);
    expect(validateFrames(output)).toBe(2); expect(output.match(/retry: 3000/g)).toHaveLength(1);
    await f.clock.advance(LIVE_STREAM_LIFETIME_MS - 1); expect(f.listeners.size).toBe(1);
    await f.clock.advance(1); expect(f.listeners.size).toBe(0); expect(f.unsubscribed()).toBe(1);
    expect((await reader.read()).done).toBe(true); expect(f.clock.pending.size).toBe(0);
  } finally { await reader.cancel(); }
});

test("invalid feed output closes without writing unvalidated data; slow consumers are bounded and lifetime still enforced", async () => {
  const f = fixture(), response = await f.app.request("/security/live"), reader = response.body!.getReader();
  try {
    await chunk(reader); await chunk(reader);
    for (const listener of f.listeners) listener({ event: "tick", data: { ...tick.data, at: "invalid" } });
    expect((await reader.read()).done).toBe(true); expect(f.listeners.size).toBe(0);
  } finally { await reader.cancel(); }
  const slow = await f.app.request("/security/live");
  for (let i = 0; i < 10; i++) for (const listener of f.listeners) listener(tick);
  await flush(); expect(f.listeners.size).toBe(0); await slow.body!.cancel();
  const idle = await f.app.request("/security/live"); await f.clock.advance(LIVE_STREAM_LIFETIME_MS);
  expect(f.listeners.size).toBe(0); expect(f.clock.pending.size).toBe(0); await idle.body!.cancel();
});
