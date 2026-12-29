import type { Hono } from "hono";

export interface AdminServer { port: number; stop(): Promise<void> }
export interface AdminBind { hostname?: string; port?: number }
export interface ServerAdapter { startAdminServer(app: Hono, options?: AdminBind): AdminServer }

export const adminIdleTimeoutSeconds = 255;

export function startAdminServer(app: Hono, { hostname = "0.0.0.0", port = 81 }: AdminBind = {}): AdminServer {
  const server = Bun.serve({ hostname, port, fetch: app.fetch, idleTimeout: adminIdleTimeoutSeconds });
  return { port: server.port ?? port, async stop() { await server.stop(true); } };
}
