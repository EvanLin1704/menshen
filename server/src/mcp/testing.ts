import { join } from "node:path";
import { z } from "@npc/shared";
import { createApiTokens } from "../auth/api-tokens";
import { httpRaw } from "../logs/testing";
import { securityFixture } from "../security/testing";

export const MODERN = "2026-07-28";
export const LEGACY = "2025-06-18";
const RpcSchema = z.object({ result: z.record(z.string(), z.unknown()).optional(), error: z.object({ code: z.number(), message: z.string() }).optional() });
const ToolResultSchema = z.object({ content: z.array(z.object({ type: z.string(), text: z.string() })), structuredContent: z.record(z.string(), z.unknown()).optional(), isError: z.boolean().optional() });

export async function mcpFixture() {
  const f = await securityFixture(), admin = await f.admin();
  const tokens = createApiTokens(f.db, () => f.now().getTime());
  const token = (name = "assistant", scopes: string[] = ["mcp"], userId = admin.session.user.id) =>
    tokens.create(userId, { name, scopes, expiresAt: new Date(f.now().getTime() + 86400000).toISOString() });
  const enable = async (enabled = true) => { const response = await admin.request("/settings", "PATCH", { mcp: { enabled } }); if (response.status !== 200) throw new Error(await response.text()); };
  const send = (path: string, init: RequestInit = {}, ip = "192.0.2.10") => f.app.request(`http://npc.test${path}`, init, { requestIP: () => ({ address: ip }) });
  const headers = (secret: string, extra: Record<string, string> = {}) => ({ "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${secret}`, ...extra });
  const rpc = async (secret: string, method: string, params: Record<string, unknown> = {}, version = MODERN) => {
    const modern = version === MODERN, name = typeof params["name"] === "string" ? params["name"] : undefined;
    const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientInfo": { name: "test", version: "1.0.0" }, "io.modelcontextprotocol/clientCapabilities": {} };
    const response = await send("/mcp", { method: "POST", headers: headers(secret, { "MCP-Protocol-Version": version, ...(modern ? { "Mcp-Method": method, ...(name ? { "Mcp-Name": name } : {}) } : {}) }),
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: modern ? { ...params, _meta: meta } : params }) });
    const text = await response.text();
    const json = text.startsWith("{") ? text : text.split("\n").filter((line) => line.startsWith("data:")).at(-1)?.slice(5) ?? "null";
    return { response, text, ...RpcSchema.parse(JSON.parse(json)) };
  };
  const call = async (secret: string, name: string, args: Record<string, unknown> = {}, version = MODERN) => {
    const answer = await rpc(secret, "tools/call", { name, arguments: args }, version);
    if (!answer.result) throw new Error(answer.text);
    return ToolResultSchema.parse(answer.result);
  };
  const log = (rows: { ago: number; extra: Record<string, string> }[]) => {
    const directory = join(f.config.dataDir, "logs/access"); f.files.mkdir(directory);
    f.files.writeText(join(directory, "http.log"), [...rows].sort((a, b) => b.ago - a.ago).map(({ ago, extra }) =>
      JSON.stringify(httpRaw(0, { time: new Date(f.now().getTime() - ago * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00"), hostId: "proxy:1", ...extra }))).join("\n") + "\n");
  };
  return { ...f, administrator: admin, tokens, token, enable, send, headers, rpc, call, log };
}
