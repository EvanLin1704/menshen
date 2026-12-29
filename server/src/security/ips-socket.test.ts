import { expect, test } from "bun:test";
import { createServer } from "node:net";
import type { Socket } from "node:net";
import { join } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { createIpsSocket, IpsSocketAbsentError } from "./ips-socket";

const initial = "2026-11-11T08:27:44.871971+0000", updated = "2026-11-11T08:27:45.032337+0000";
async function fake(mode = "ok") {
  const layout = createTestLayout(), path = join(layout.directory, "command.socket"), requests: unknown[] = [];
  const clients = new Set<Socket>();
  let reloaded = false;
  const server = createServer((client) => {
    clients.add(client); client.on("close", () => clients.delete(client)); client.on("error", () => {});
    let buffer = "";
    client.on("data", (chunk: Buffer) => {
      buffer += chunk.toString();
      const end = buffer.indexOf("\n");
      if (end < 0) return;
      const input: unknown = JSON.parse(buffer.slice(0, end)); buffer = buffer.slice(end + 1); requests.push(input);
      if (mode === "timeout") return;
      if (mode === "oversized") { client.write("x".repeat(65537)); return; }
      if (mode === "malformed") { client.write("{invalid}\n"); return; }
      if (mode === "handshake-rejected") { client.write('{"return":"NOK"}\n'); return; }
      if (requests.length === 1) { client.write('{"return":"OK"}\n'); return; }
      const command = (input as { command: string }).command;
      let message: unknown;
      if (command === "version") message = "8.0.8 RELEASE";
      if (command === "uptime") message = mode === "bad-counter" ? -1 : 42;
      if (command === "ruleset-stats") message = [{ id: 0, rules_loaded: 2, rules_failed: mode === "failed" ? 1 : 0, rules_skipped: 0 }];
      if (command === "ruleset-reload-time") message = [{ id: 0, last_reload: reloaded && mode !== "stale" ? updated : initial }];
      if (command === "iface-stat") message = { pkts: 200, drop: 3, "invalid-checksums": 0, bypassed: 0 };
      if (command === "reload-rules") { reloaded = true; message = "done"; }
      const output = JSON.stringify({ return: mode === "reload-rejected" && command === "reload-rules" ? "NOK" : "OK", message }) + "\n";
      client.write(output.slice(0, 5)); setTimeout(() => { if (!client.destroyed) client.write(output.slice(5)); }, 1);
    });
  });
  try {
    await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(path, resolve); });
  } catch (error) { layout.cleanup(); throw error; }
  return { client: createIpsSocket(path), requests, async close() {
    for (const client of clients) client.destroy();
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); layout.cleanup();
  } };
}

test("IPS unix-command negotiates 0.2, validates status and confirms a blocking reload", async () => {
  const f = await fake();
  try {
    expect(await f.client.status()).toEqual({ version: "8.0.8 RELEASE", uptimeSeconds: 42,
      rules: { loaded: 2, failed: 0, updatedAt: "2026-11-11T08:27:44.871Z" }, capture: { packets: 200, drops: 3 } });
    expect(f.requests[0]).toEqual({ version: "0.2" });
    expect(f.requests).toContainEqual({ command: "iface-stat", arguments: { iface: "eth0" } });
  } finally { await f.close(); }
  const reload = await fake();
  try { expect(await reload.client.reload()).toEqual({ count: 2, updatedAt: "2026-11-11T08:27:45.032Z" }); }
  finally { await reload.close(); }
});

for (const mode of ["failed", "stale", "reload-rejected"]) test(`IPS unix-command rejects ${mode} reload`, async () => {
  const f = await fake(mode);
  try { expect(await f.client.reload().catch((error: unknown) => error)).toBeInstanceOf(Error); } finally { await f.close(); }
});
for (const mode of ["malformed", "oversized", "handshake-rejected", "bad-counter", "timeout"]) test(`IPS unix-command bounds ${mode} replies`, async () => {
  const f = await fake(mode);
  try { expect(await f.client.status().catch((error: unknown) => error)).toBeInstanceOf(Error); } finally { await f.close(); }
});

test("IPS unix-command honours cancellation and distinguishes an absent socket", async () => {
  const f = await fake("timeout");
  try { expect(await f.client.status(AbortSignal.timeout(20)).catch(String)).toContain("cancelled"); } finally { await f.close(); }
  const layout = createTestLayout();
  try { expect(await createIpsSocket(join(layout.directory, "absent.socket")).status().catch((error: unknown) => error)).toBeInstanceOf(IpsSocketAbsentError); }
  finally { layout.cleanup(); }
});
