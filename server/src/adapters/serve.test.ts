import { expect, test } from "bun:test";
import { Hono } from "hono";
import { adminIdleTimeoutSeconds, startAdminServer } from "./serve";

test("a kept-alive admin connection survives a request longer than Bun's default idle timeout", async () => {
  expect(adminIdleTimeoutSeconds).toBe(255);
  const app = new Hono();
  app.get("/fast", (c) => c.text("fast"));
  app.get("/slow", async (c) => { await new Promise((resolve) => setTimeout(resolve, 12_000)); return c.text("slow"); });
  const server = startAdminServer(app, { hostname: "127.0.0.1", port: 0 }); const port = server.port;
  let buffer = ""; let closed = false;
  const until = async (predicate: () => boolean, timeout: number) => {
    const deadline = Date.now() + timeout;
    while (!predicate()) { if (Date.now() > deadline) return false; await new Promise((resolve) => setTimeout(resolve, 50)); }
    return true;
  };
  const socket = await Bun.connect({ hostname: "127.0.0.1", port, socket: {
    data(_socket, chunk) { buffer += new TextDecoder().decode(chunk); }, close() { closed = true; }, error() { closed = true; } } });
  try {
    socket.write("GET /fast HTTP/1.1\r\nHost: admin\r\n\r\n");
    expect(await until(() => buffer.endsWith("fast"), 2_000)).toBe(true); expect(buffer).toContain("HTTP/1.1 200");
    buffer = "";
    socket.write("GET /slow HTTP/1.1\r\nHost: admin\r\n\r\n");
    expect(await until(() => closed || buffer.endsWith("slow"), 20_000)).toBe(true);
    expect(closed).toBe(false); expect(buffer).toContain("HTTP/1.1 200"); expect(buffer.endsWith("slow")).toBe(true);
  } finally { socket.end(); await server.stop(); }
}, 30_000);
