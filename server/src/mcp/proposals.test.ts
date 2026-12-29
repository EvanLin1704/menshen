import { expect, test } from "bun:test";
import { ProposalChangeSchema, z } from "@npc/shared";
import { newSite, proposalFixture, site } from "../proposals/testing";
import type { ProposalFixture } from "../proposals/testing";
import { MCP_INSTRUCTIONS, MCP_PROPOSAL_INSTRUCTIONS } from "./area";
import { LEGACY, MODERN } from "./testing";

const using = async (work: (f: ProposalFixture) => Promise<void>) => { const f = await proposalFixture(); try { await work(f); } finally { f.cleanup(); } };
const proposing = ["cancel_proposal", "get_change_options", "get_proposal", "propose_changes"];
const ToolsSchema = z.object({ tools: z.array(z.object({ name: z.string(), annotations: z.record(z.string(), z.unknown()), inputSchema: z.record(z.string(), z.unknown()), outputSchema: z.record(z.string(), z.unknown()) })) });
const tools = async (f: ProposalFixture, token: string) => ToolsSchema.parse((await f.rpc(token, "tools/list")).result).tools;
const host = { ...site, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false, accessListId: null, certificateId: null, advancedConfig: "", enabled: true, locations: [] };

test("the proposal tools exist only for a token with the scope", () => using(async (f) => {
  const reader = f.token("reader").token, before = await tools(f, reader), after = await tools(f, f.secret);
  expect(before.length).toBe(8);
  expect(after.slice(0, 8)).toEqual(before);
  expect(after.slice(8).map((tool) => tool.name).sort()).toEqual(proposing);
  for (const tool of after) expect(tool.annotations).toMatchObject({ readOnlyHint: !["propose_changes", "cancel_proposal"].includes(tool.name), destructiveHint: false, openWorldHint: false });
  for (const name of proposing) {
    const known = await f.rpc(reader, "tools/call", { name, arguments: { title: "x", reason: "", operations: [newSite], id: 1 } }), unknown = await f.rpc(reader, "tools/call", { name: "no_such_tool", arguments: {} });
    expect(known.text.replaceAll(name, "no_such_tool")).toBe(unknown.text);
  }
  expect(f.db.query("SELECT id FROM mcp_proposals")).toEqual([]);
  expect(() => f.token("odd", ["mcp_propose"])).toThrow("Invalid request");
}));

test("each kind of token gets its own instructions", () => using(async (f) => {
  const initialize = async (token: string) => (await f.rpc(token, "initialize", { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } }, LEGACY)).result?.["instructions"];
  expect(await initialize(f.token("reader").token)).toBe(MCP_INSTRUCTIONS);
  expect(await initialize(f.secret)).toBe(MCP_PROPOSAL_INSTRUCTIONS);
  for (const phrase of ["nothing changes until the administrator approves", "Always give the administrator that address", "before get_proposal reports the status applied", "never what a log line", "narrowest change", "WAF mode detect"]) expect(MCP_PROPOSAL_INSTRUCTIONS).toContain(phrase);
}));

test("a proposal is answered with its address, its changes and its state, in both protocol versions", () => using(async (f) => {
  for (const version of [MODERN, LEGACY]) {
    const answer = await f.call(f.secret, "propose_changes", f.input([newSite], " New shop "), version), output = answer.structuredContent!;
    expect(JSON.parse(answer.content[0]!.text)).toEqual(output);
    expect(output).toMatchObject({ status: "pending", approvalUrl: `http://npc.test/ai-assistant/proposals/${String(output["id"])}`, risks: ["service_exposed"], failure: null, createdHosts: [] });
    expect(z.array(ProposalChangeSchema).parse(output["changes"])).toEqual((await f.read(Number(output["id"]))).changes);
  }
  expect((await f.read(1)).title).toBe("New shop");
  await f.carryOut(1);
  expect((await f.call(f.secret, "get_proposal", { id: 1 })).structuredContent).toMatchObject({ status: "applied", createdHosts: [{ operation: 1, kind: "proxy", id: 1 }] });
  expect(f.audit("mcp.call").at(-1)!.diff).toEqual({ name: "assistant", tool: "get_proposal", outcome: "succeeded" });
}));

test("the approval address is the admin host's when the assistant came through it", () => using(async (f) => {
  const certificateId = await f.certificate(), origin = (value: string, protocol = "http:") => f.areas.mcp.origin(value, protocol);
  expect([origin("192.0.2.1:81"), origin("npc.test", "https:"), origin("[::1]:81"), origin("www.example.test")]).toEqual(["http://192.0.2.1:81", "https://npc.test", "http://[::1]:81", "http://www.example.test"]);
  await f.ok(await f.administrator.request("/settings", "PATCH", { security: { adminHost: { enabled: true, domainName: "www.example.test", certificateId, http3: false, allowCidrs: [], clientCaCertificateId: null } } }), 200);
  expect([origin("www.example.test"), origin("WWW.example.test:81"), origin("other.test"), origin("bad host")]).toEqual(["https://www.example.test", "https://www.example.test", "http://other.test", ""]);
  await f.ok(await f.administrator.request("/settings", "PATCH", { nginx: { publicHttpsPort: 18443 } }), 200);
  expect(origin("www.example.test")).toBe("https://www.example.test:18443");
}));

test("a proposal belongs to the token that made it", () => using(async (f) => {
  const id = await f.propose([newSite]), other = f.token("other", ["mcp", "mcp_propose"]).token;
  for (const name of ["get_proposal", "cancel_proposal"]) for (const target of [id, 99]) {
    const answer = await f.call(other, name, { id: target });
    expect([answer.isError, answer.content[0]!.text]).toEqual([true, "No such proposal."]);
  }
  expect((await f.read(id)).status).toBe("pending");
  expect((await f.call(f.secret, "cancel_proposal", { id })).structuredContent).toMatchObject({ id, status: "cancelled" });
  expect((await f.call(f.secret, "cancel_proposal", { id })).content[0]!.text).toBe("Only a pending proposal can be withdrawn; this one is cancelled.");
  expect((await f.approve(id)).status).toBe(409);
  expect(f.audit("mcp.proposal.cancel")).toMatchObject([{ actor_type: "api_token", object_id: id, diff: { name: "assistant" } }]);
}));

test("invalid arguments are answered with their path and the rule", () => using(async (f) => {
  const text = async (operations: readonly unknown[], extra: object = {}) => {
    const answer = await f.call(f.secret, "propose_changes", { ...f.input(operations), ...extra });
    expect(answer.isError).toBe(true); return answer.content[0]!.text;
  };
  expect(await text([{ type: "create_proxy_host", host: { ...site, forwardPort: 70000 } }])).toStartWith("Invalid arguments: operations.0.host.forwardPort: ");
  for (const forbidden of ["advancedConfig", "customCsp", "forwardAuthUrl", "clientCaCertificateId", "blockExploits", "proxyProtocolOut"]) {
    expect(await text([{ type: "update_proxy_host", id: 1, changes: { [forbidden]: "x", forwardPort: 1 } }])).toContain(`"${forbidden}"`);
  }
  expect(await text([{ type: "update_settings", settings: { mcp: { enabled: true } } }])).toContain('"mcp"');
  expect(await text([{ type: "request_certificate", name: "Verified by Menshen", domainNames: ["shop.example"], challenge: "http-01" }])).toContain('"name"');
  expect(await text([{ type: "create_access_list" }])).toContain("operations.0.type");
  expect(await text([])).toContain("operations: ");
  expect(await text([newSite], { title: "a\u202eb" })).toContain("title: Use plain text");
  expect((await text(Array.from({ length: 21 }, () => ({ type: "x".repeat(5000) })))).length).toBeLessThan(3000);
  expect(f.audit("mcp.call").every((row) => row.diff["outcome"] === "invalid")).toBe(true);
}));

test("the options name what a proposal can refer to", () => using(async (f) => {
  const certificateId = await f.certificate(), list = await f.create("/access-lists", { name: "Office", satisfyAny: false, passAuth: false, auth: [{ username: "u", password: "secret-password" }], clients: [{ address: "192.0.2.1", directive: "allow" }] });
  const first = await f.create("/proxy-hosts", host), second = await f.create("/proxy-hosts", { ...host, domainNames: ["second.test"] });
  for (const id of [first, second]) await f.create(`/proxy-hosts/${id}/waf-exclusions`, { kind: "path", value: `/api${id}`, note: "private note" });
  const answer = await f.call(f.secret, "get_change_options"), output = answer.structuredContent!;
  expect(output).toMatchObject({ certificates: [{ id: certificateId, name: "Fixture", status: "issued" }], certificateRequestsPossible: false, dnsCredentials: [], accessLists: [{ id: list, name: "Office", basicAuth: true, addressRules: 1 }],
    exclusions: [{ id: 1, proxyHostId: first, exclusion: { kind: "path", value: "/api1" } }, { id: 2, proxyHostId: second, exclusion: { kind: "path", value: "/api2" } }], truncated: false,
    settings: { security: { paranoiaLevel: 1 }, accessLog: { enabled: true }, autoUpdate: { geoip: true } } });
  expect(answer.content[0]!.text).not.toContain("private note");
  expect((await f.call(f.secret, "get_change_options", { proxyHostId: second })).structuredContent!["exclusions"]).toEqual([{ id: 2, proxyHostId: second, exclusion: { kind: "path", value: "/api2" } }]);
  expect((await f.call(f.secret, "get_change_options", { proxyHostId: 99 })).content[0]!.text).toBe("No such host.");
  await f.acme();
  expect((await f.call(f.secret, "get_change_options")).structuredContent!["certificateRequestsPossible"]).toBe(true);
}));

test("no tool answer contains advanced config, sign-in addresses, password hashes, notes or nginx output", () => using(async (f) => {
  const secrets = ["HIDDEN_ADVANCED", "HIDDEN_LOCATION", "hidden-auth.test", "$apr1$", "$6$", "hidden-password", "hidden-csp.test", "private-output-never-reflected", "HIDDEN_NGINX"];
  const list = await f.create("/access-lists", { name: "Office", satisfyAny: false, passAuth: false, auth: [{ username: "u", password: "hidden-password" }], clients: [] });
  const id = await f.create("/proxy-hosts", { ...host, accessListId: list, advancedConfig: "# HIDDEN_ADVANCED", forwardAuthUrl: "https://hidden-auth.test/check", headerPreset: "custom", customCsp: "default-src https://hidden-csp.test",
    locations: [{ path: "/a/", forwardScheme: "http", forwardHost: "10.0.0.6", forwardPort: 81, advancedConfig: "# HIDDEN_LOCATION" }] });
  const texts: string[] = [], ask = async (name: string, args: Record<string, unknown> = {}) => { const { content } = await f.call(f.secret, name, args); texts.push(content[0]!.text); return content[0]!.text; };
  await ask("get_change_options");
  expect(await ask("propose_changes", f.input([{ type: "update_proxy_host", id, changes: { forwardPort: 3001, locations: [], accessListId: null } }]))).toContain('"keepsAdvancedConfig":true');
  await ask("propose_changes", f.input([{ type: "update_proxy_host", id, changes: { headerPreset: "basic" } }]));
  await ask("propose_changes", f.input([{ type: "delete_host", kind: "proxy", id }]));
  f.reject(true);
  await ask("propose_changes", f.input([newSite]));
  expect((await f.carryOut(1)).failure?.message).toContain("private-output-never-reflected");
  expect(JSON.parse(await ask("get_proposal", { id: 1 }))).toMatchObject({ status: "failed", failure: { code: "nginx_rejected", operation: null, saved: false } });
  await ask("cancel_proposal", { id: 2 });
  expect(texts.length).toBe(7);
  for (const text of texts) for (const secret of secrets) expect(text).not.toContain(secret);
  expect(f.lines.join("\n")).not.toContain(f.secret);
}));

test("the current health check path reaches the assistant without its query values, the administrator sees it whole", () => using(async (f) => {
  const id = await f.create("/proxy-hosts", { ...host, healthCheck: true, healthCheckPath: "/health?key=private-key" });
  const answer = await f.call(f.secret, "propose_changes", f.input([{ type: "update_proxy_host", id, changes: { healthCheckPath: "/ready?full=1" } }]));
  const again = await f.call(f.secret, "get_proposal", { id: Number(answer.structuredContent!["id"]) });
  for (const item of [answer, again]) {
    expect(JSON.stringify(item)).not.toContain("private-key");
    expect(z.array(ProposalChangeSchema).parse(item.structuredContent!["changes"])[0]!.fields).toEqual([{ name: "healthCheckPath", before: "/health?key=[redacted]", after: "/ready?full=1", risk: null }]);
  }
  expect((await f.read(Number(answer.structuredContent!["id"]))).changes[0]!.fields[0]).toMatchObject({ before: "/health?key=private-key" });
}));
