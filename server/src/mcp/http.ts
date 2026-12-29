import { ApiErrorCode, ApiErrorSchema, MCP_PATH } from "@npc/shared";
import type { Context, Hono } from "hono";
import type { ContentfulStatusCode, StatusCode } from "hono/utils/http-status";
import { AuthError, createCallLimiter, requestMeta } from "../auth";
import type { McpCaller } from "../auth";
import type { McpArea } from "./area";

export const BODY_LIMIT = 256 * 1024;
export const CALLS_PER_MINUTE = 60;
export const CONCURRENT_CALLS = 2;
const unknownRoute = (c: Context) => c.json(ApiErrorSchema.parse({ error: { code: "not_found", message: "API route not found" } }), 404);
const rejected = (c: Context, status: ContentfulStatusCode, code: number, message: string) => c.json({ jsonrpc: "2.0", id: null, error: { code, message } }, status);

export function sameOrigin(origin: string | undefined, host: string): boolean {
  if (origin === undefined) return true;
  try {
    const url = new URL(origin);
    return ["http:", "https:"].includes(url.protocol) && url.host === new URL(`${url.protocol}//${host}`).host;
  } catch { return false; }
}
async function readBody(c: Context): Promise<string> {
  const tooLarge = () => new AuthError(413, ApiErrorCode.Validation, "Request body too large");
  if (Number(c.req.header("Content-Length") ?? 0) > BODY_LIMIT) throw tooLarge();
  const reader = c.req.raw.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > BODY_LIMIT) { await reader.cancel(); throw tooLarge(); }
      chunks.push(chunk.value);
    }
  } finally { reader.releaseLock(); }
  return Buffer.concat(chunks).toString("utf8");
}

export function registerMcp(app: Hono, area: McpArea, authenticate: (c: Context) => McpCaller, now: () => Date): void {
  const limiter = createCallLimiter(() => now().getTime(), { perMinute: CALLS_PER_MINUTE, concurrent: CONCURRENT_CALLS });
  app.all(MCP_PATH, async (c) => {
    c.header("Cache-Control", "no-store");
    if (!area.enabled()) return unknownRoute(c);
    if (c.req.method !== "POST") {
      c.header("Allow", "POST");
      throw new AuthError(405, ApiErrorCode.Validation, "Method not allowed");
    }
    if (!sameOrigin(c.req.header("Origin"), c.req.header("Host") ?? new URL(c.req.url).host)) throw new AuthError(403, ApiErrorCode.Forbidden, "Forbidden");
    const caller = authenticate(c), release = limiter.enter(c, caller.tokenId);
    try {
      const text = await readBody(c);
      let body: unknown;
      try { body = JSON.parse(text) as unknown; } catch { return rejected(c, 400, -32700, "Parse error"); }
      if (Array.isArray(body)) return rejected(c, 400, -32600, "JSON-RPC batches are not supported");
      const url = new URL(c.req.url);
      const response = await area.handle(c.req.raw, body, { ...caller, ...requestMeta(c), origin: area.origin(c.req.header("Host") ?? url.host, url.protocol) });
      const bytes = await response.arrayBuffer(), type = response.headers.get("Content-Type");
      if (type !== null) c.header("Content-Type", type);
      return c.newResponse(bytes.byteLength ? bytes : null, { status: response.status as StatusCode });
    } finally { release(); }
  });
  app.all(`${MCP_PATH}/*`, (c) => { c.header("Cache-Control", "no-store"); return unknownRoute(c); });
  app.use("/.well-known/*", async (c: Context, next) => {
    if (!/^\/\.well-known\/(?:oauth-|openid-configuration)/i.test(c.req.path)) { await next(); return; }
    c.header("Cache-Control", "no-store");
    return unknownRoute(c);
  });
}
