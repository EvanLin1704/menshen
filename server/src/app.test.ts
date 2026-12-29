import { describe, expect, test } from "bun:test";
import { HealthzSchema } from "@npc/shared";
import { createApp } from "./app";
import { createLogger } from "./adapters/logger";

describe("GET /healthz", () => {
  test("returns a schema-validated health response without opening a socket", async () => {
    const response = await createApp().request("/healthz");

    expect(response.status).toBe(200);
    const healthz = HealthzSchema.parse(await response.json());

    expect(healthz.status).toBe("ok");
    expect(healthz.version).toBe("0.4.0");
    expect(healthz.uptimeSeconds).toBeGreaterThanOrEqual(0);
  });
});

test("health includes current nginx status and inventory without listening on a socket", async () => {
  const app = createApp({ nginx: () => ({ running: true, pid: 123, restarts: 2, since: null, lastExitCode: 1 }),
    inventory: { nginx: "1.30.6", openssl: "3.5.9", bun: "1.4.2" }, logger: createLogger("test", () => {}) });
  const response = await app.request("/healthz");
  const health = HealthzSchema.parse(await response.json());
  expect(health.nginx).toEqual({ running: true, pid: 123, restarts: 2 });
  expect(health.inventory?.bun).toBe("1.4.2");
});

test("placeholder, security headers and request id apply to every other GET", async () => {
  const lines: string[] = [];
  const app = createApp({ logger: createLogger("test", (line) => { lines.push(line); }) });
  for (const path of ["/", "/ui/unknown"]) {
    const response = await app.request(path, { headers: { "X-Request-Id": "test-request" } });
    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Security-Policy")).toBe("default-src 'none'; style-src 'unsafe-inline'");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(response.headers.get("X-Request-Id")).toBe("test-request");
    expect(await response.text()).toContain("The UI arrives with the Angular build");
  }
  expect(lines[0]).toContain('"requestId":"test-request"');
  const response = await app.request("/");
  expect(response.headers.get("X-Request-Id")).toMatch(/^[0-9a-f-]{36}$/);
  expect((await app.request("/other", { method: "POST" })).status).toBe(404);
});
