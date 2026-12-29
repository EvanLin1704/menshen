const [url, tool, args = "{}"] = process.argv.slice(2);
const token = process.env.MCP_TOKEN ?? "";
const version = "2026-07-28";
const method = tool === "tools/list" || tool === "server/discover" ? tool : "tools/call";
const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientInfo": { name: "npc-acceptance", version: "1.0.0" },
  "io.modelcontextprotocol/clientCapabilities": {} };
const params = method === "tools/call" ? { name: tool, arguments: JSON.parse(args), _meta: meta } : { _meta: meta };
const response = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
  "MCP-Protocol-Version": version, "Mcp-Method": method, ...(method === "tools/call" ? { "Mcp-Name": tool } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
const text = await response.text();
if (response.status !== 200) { console.log(JSON.stringify({ http: response.status, body: text.slice(0, 400) })); process.exit(response.status === 401 ? 41 : 1); }
const body = JSON.parse(text.startsWith("{") ? text : text.split("\n").filter((line) => line.startsWith("data:")).at(-1).slice(5));
if (body.error) { console.log(JSON.stringify(body.error)); process.exit(2); }
console.log(JSON.stringify(body.result.structuredContent ?? body.result));
if (body.result.isError) process.exit(3);
