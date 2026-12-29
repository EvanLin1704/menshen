import { expect, test } from "bun:test";
import { join } from "node:path";
import { PROPOSAL_LIMIT, ProposalPageSchema, z } from "@npc/shared";
import type { ProposalOperation } from "@npc/shared";
import { CHECK_GENERATION } from "../nginx/reconciler";
import { createRunner } from "./run";
import { KEEP_UNDECIDED } from "./service";
import { newSite, proposalFixture, site } from "./testing";
import type { ProposalFixture } from "./testing";

const using = async (work: (f: ProposalFixture) => Promise<void>) => { const f = await proposalFixture(); try { await work(f); } finally { f.cleanup(); } };
const DAY = 86_400_000;
const full = { ...site, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false,
  accessListId: null, certificateId: null, advancedConfig: "", enabled: true, locations: [], wafMode: "detect" };
const generations = (f: ProposalFixture) => f.db.query("SELECT id, trigger, status FROM config_generations ORDER BY id");
const hosts = (f: ProposalFixture) => f.db.query("SELECT id, forward_port, enabled FROM proxy_hosts ORDER BY id");
const requestCertificate: ProposalOperation = { type: "request_certificate", domainNames: ["example.test", "www.example.test"], challenge: "http-01" };
const own = ["mcp_proposals", "audit_log", "api_tokens", "sqlite_sequence", "sessions"];

test("the dry run changes no table, file, link or generation and calls no settings listener", () => using(async (f) => {
  const host = await f.create("/proxy-hosts", full), heard: string[][] = [], actor = f.areas.auth.administrator(1)!;
  f.areas.settings.onChange((sections) => { heard.push(sections); });
  const operations: ProposalOperation[] = [{ type: "update_settings", settings: { accessLog: { retentionDays: 1 } } }, { type: "update_proxy_host", id: host, changes: { forwardPort: 9 } },
    { type: "add_waf_exclusion", proxyHostId: host, exclusion: { kind: "rule_id", value: "942100" } }, { type: "create_stream", host: { incomingPort: 5432, forwardingHost: "10.0.0.9", forwardingPort: 5432 } }, { type: "delete_host", kind: "proxy", id: host }];
  const before = f.dump(), files = f.tree(), commands = f.commands.length, appsec = f.appsecCalls(), settings = f.areas.settings.read();
  const run = createRunner({ hosts: f.areas.hosts, certificates: f.areas.certs, settings: f.areas.settings, exclusions: f.areas.security.exclusions, audit: f.areas.auth.audit });
  const check = await f.areas.engine.check(() => run({ proposalId: 0, operations, actor, meta: {} }));
  expect([check.accepted, check.value.changes.length, check.value.sections]).toEqual([true, 5, ["logs"]]);
  expect(f.dump()).toEqual(before); expect(f.tree()).toEqual(files);
  expect(f.areas.settings.read()).toEqual(settings);
  expect([heard, f.commands.length, f.appsecCalls()]).toEqual([[], commands, appsec]);
  const rest = f.dump(own);
  await f.propose(operations);
  expect(f.dump(own)).toEqual(rest); expect(f.tree()).toEqual(files); expect(heard).toEqual([]);
  expect(f.audit("mcp.proposal.create")).toEqual([{ actor_type: "api_token", actor_label: "admin@example.test", object_type: "mcp", object_id: 1,
    diff: { name: "assistant", operations: operations.map((operation) => operation.type), risks: ["deletes", "waf_weaker", "destination_changed", "service_exposed", "logs_reduced"] } }]);
}));

test("an approval commits everything at once, announces the settings and applies one generation as the approver", () => using(async (f) => {
  const heard: string[][] = [], actions = () => f.db.query<{ action: string }>("SELECT action FROM audit_log WHERE action LIKE 'mcp.proposal.%' ORDER BY id").map((row) => row.action);
  f.areas.settings.onChange((sections) => { heard.push(sections); });
  const id = await f.propose([newSite, { type: "create_dead_host", host: { domainNames: ["gone.test"] } }, { type: "update_settings", settings: { accessLog: { retentionDays: 3 } } }]), before = generations(f).length;
  const answer = await f.approve(id);
  expect(answer.status).toBe(202);
  expect(await answer.json()).toMatchObject({ id, status: "applying", decidedBy: "admin@example.test", finishedAt: null });
  await f.areas.proposals.idle();
  expect(await f.read(id)).toMatchObject({ status: "applied", failure: null });
  expect(generations(f).slice(before)).toEqual([{ id: before + 1, trigger: "proposal", status: "applied" }]);
  expect(heard).toEqual([["logs"]]);
  expect(actions()).toEqual(["mcp.proposal.create", "mcp.proposal.approve", "mcp.proposal.finish"]);
  expect(f.audit("mcp.proposal.approve")[0]).toMatchObject({ actor_type: "user", actor_label: "admin@example.test", object_id: id });
  expect(f.audit("mcp.proposal.finish")[0]).toMatchObject({ actor_type: "user", diff: { name: "assistant", outcome: "applied" } });
  expect(f.db.query("SELECT DISTINCT actor_type FROM audit_log WHERE action LIKE '%.create' AND action NOT LIKE 'mcp.%'")).toEqual([{ actor_type: "user" }]);
}));

test("a proposal is outdated when a value it shows has changed, not when another one did", () => using(async (f) => {
  const host = await f.create("/proxy-hosts", full), change = (changes: object) => ({ type: "update_proxy_host", id: host, changes });
  const edit = async (value: object) => { await f.ok(await f.administrator.request(`/proxy-hosts/${host}`, "PATCH", { ...full, ...value }), 200); };
  const first = await f.propose([change({ forwardPort: 4000 })]);
  await edit({ cachingEnabled: true });
  expect((await f.carryOut(first)).status).toBe("applied");
  expect(f.areas.hosts.proxy.get(host, f.areas.auth.administrator(1)!)).toMatchObject({ forwardPort: 4000, cachingEnabled: true });
  const second = await f.propose([change({ forwardPort: 5000 })]), third = await f.propose([change({ forwardPort: 6000 })]);
  await edit({ forwardPort: 6000 });
  const count = generations(f).length;
  for (const id of [second, third]) expect(await f.carryOut(id)).toMatchObject({ status: "outdated", failure: null });
  const fourth = await f.propose([change({ forwardPort: 7000 })]);
  await edit({ forwardPort: 6000, advancedConfig: "proxy_read_timeout 60s;" });
  expect((await f.carryOut(fourth)).status).toBe("outdated");
  expect(hosts(f)).toEqual([{ id: host, forward_port: 6000, enabled: 1 }]);
  expect(generations(f).length).toBe(count + 1);
  expect(f.audit("mcp.proposal.finish").map((row) => row.diff["outcome"])).toEqual(["applied", "outdated", "outdated", "outdated"]);
}));

test("a refusal at approval names the operation, and nothing is saved", () => using(async (f) => {
  const host = await f.create("/proxy-hosts", { ...full, domainNames: ["old.test"] });
  const id = await f.propose([newSite, { type: "delete_host", kind: "proxy", id: host }]);
  await f.ok(await f.administrator.request(`/proxy-hosts/${host}`, "DELETE"), 200);
  expect(await f.carryOut(id)).toMatchObject({ status: "failed", failure: { code: "operation_rejected", operation: 2, saved: false } });
  expect(hosts(f)).toEqual([]);
}));

test("the last operation failing at commit takes the earlier ones with it", () => using(async (f) => {
  await f.acme();
  const host = await f.create("/proxy-hosts", { ...full, domainNames: ["old.test"] }), operations: ProposalOperation[] = [requestCertificate, newSite, { type: "delete_host", kind: "proxy", id: host }];
  const gone = await f.propose(operations);
  f.issue(async () => { await f.ok(await f.administrator.request(`/proxy-hosts/${host}`, "DELETE"), 200); });
  expect(await f.carryOut(gone)).toMatchObject({ status: "failed", failure: { code: "operation_rejected", operation: 3, saved: false } });
  expect(hosts(f)).toEqual([]);
  expect(f.db.query("SELECT id, status FROM certificates")).toEqual([{ id: 1, status: "issued" }]);
  expect(f.audit("certificates.post").at(-1)).toMatchObject({ actor_type: "user", object_type: "certificates", object_id: 1 });
}));

test("a shown value that changes while the certificate is being issued makes the proposal outdated", () => using(async (f) => {
  await f.acme();
  const host = await f.create("/proxy-hosts", { ...full, domainNames: ["old.test"] });
  const id = await f.propose([requestCertificate, newSite, { type: "update_proxy_host", id: host, changes: { forwardPort: 4000 } }]);
  f.issue(async () => { await f.ok(await f.administrator.request(`/proxy-hosts/${host}`, "PATCH", { ...full, domainNames: ["old.test"], forwardPort: 3500 }), 200); });
  expect(await f.carryOut(id)).toMatchObject({ status: "outdated", failure: null });
  expect(hosts(f)).toEqual([{ id: host, forward_port: 3500, enabled: 1 }]);
}));

test("a certificate that is not issued stops the proposal before anything is changed", () => using(async (f) => {
  await f.acme(); f.issue(undefined, 1);
  const id = await f.propose([newSite, requestCertificate, { type: "request_certificate", domainNames: ["second.test"], challenge: "http-01" }]), before = generations(f);
  const failed = await f.carryOut(id);
  expect(failed).toMatchObject({ status: "failed", failure: { code: "certificate_failed", operation: 2, saved: false } });
  expect(failed.failure!.message).toContain("unauthorized");
  expect([hosts(f), generations(f)]).toEqual([[], before]);
  expect(f.db.query("SELECT status FROM certificates")).toEqual([{ status: "failed" }]);
}));

test("an approver who is disabled while the certificate is being issued has not approved", () => using(async (f) => {
  await f.acme();
  await f.ok(await f.administrator.request("/users", "POST", { email: "second@example.test", name: "Second", password: "test-password-123456", role: "admin" }), 201);
  const second = await f.identity("second@example.test"), id = await f.propose([requestCertificate, newSite]);
  f.issue(async () => { await f.ok(await f.administrator.request("/users/2", "PATCH", { isDisabled: true }), 200); });
  expect((await f.approve(id, second)).status).toBe(202);
  await f.areas.proposals.idle();
  expect(await f.read(id)).toMatchObject({ status: "failed", decidedBy: "second@example.test", failure: { code: "not_authorized", operation: null, saved: false } });
  expect(hosts(f)).toEqual([]);
}));

test("only a signed-in administrator with a CSRF token decides", () => using(async (f) => {
  const id = await f.propose([newSite]), paths = [`/mcp/proposals/${id}/approve`, `/mcp/proposals/${id}/reject`];
  const people = [];
  for (const role of ["operator", "viewer"]) {
    await f.ok(await f.administrator.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role }), 201);
    people.push(await f.identity(`${role}@example.test`));
  }
  const login = await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "test-password-123456" }), cookie = login.headers.get("Set-Cookie")?.split(";")[0] ?? "";
  const ordinary = f.token("automation", ["read", "write"]).token;
  for (const path of paths) {
    for (const person of people) expect((await person.request(path, "POST")).status).toBe(403);
    expect((await f.raw(path, "POST", undefined, { Cookie: cookie })).status).toBe(403);
    expect((await f.raw(path, "POST")).status).toBe(401);
    expect((await f.raw(path, "POST", undefined, { Authorization: `Bearer ${ordinary}` })).status).toBe(403);
    expect((await f.raw(path, "POST", undefined, { Authorization: `Bearer ${f.secret}` })).status).toBe(403);
    expect((await f.administrator.request(path, "POST", { force: true })).status).toBe(400);
  }
  for (const person of people) for (const path of ["/mcp/proposals", `/mcp/proposals/${id}`]) expect((await person.request(path)).status).toBe(403);
  const token = { kind: "api_token" as const, userId: 1, role: "admin" as const, tokenScopes: ["read" as const, "write" as const], label: "admin@example.test" };
  expect(() => f.areas.proposals.approve(id, token, {})).toThrow("Forbidden");
  expect(() => f.areas.proposals.reject(id, token, {})).toThrow("Forbidden");
  expect((await f.raw(`/mcp/proposals/${id}`, "GET", undefined, { Authorization: `Bearer ${ordinary}` })).status).toBe(200);
  expect(await f.read(id)).toMatchObject({ status: "pending", decidedBy: null });
  expect(hosts(f)).toEqual([]);
}));

test("proposals are applied one at a time and only once", () => using(async (f) => {
  await f.acme();
  const slow = await f.propose([requestCertificate, newSite]), other = await f.propose([{ type: "create_dead_host", host: { domainNames: ["gone.test"] } }]);
  const gate = Promise.withResolvers<undefined>(); f.issue(() => gate.promise);
  const answers = await Promise.all([f.approve(slow), f.approve(slow)]);
  expect(answers.map((answer) => answer.status).sort()).toEqual([202, 409]);
  for (const id of [slow, other]) expect((await f.approve(id)).status).toBe(409);
  expect((await f.administrator.request(`/mcp/proposals/${slow}/reject`, "POST")).status).toBe(409);
  expect((await f.read(slow)).status).toBe("applying");
  gate.resolve(undefined); await f.areas.proposals.idle();
  expect((await f.read(slow)).status).toBe("applied");
  expect((await f.approve(slow)).status).toBe(409);
  expect((await f.carryOut(other)).status).toBe("applied");
  expect(hosts(f).length).toBe(1);
}));

test("nginx refusing the result stops the approval; refusing it only at the real apply reports what was saved", () => using(async (f) => {
  const refused = await f.propose([newSite]);
  f.reject(true);
  const answer = await f.attempt([{ type: "create_dead_host", host: { domainNames: ["gone.test"] } }]);
  expect([answer.isError, answer.content[0]!.text]).toEqual([true, "nginx does not accept the configuration that these operations would result in. Nothing was saved."]);
  expect(await f.carryOut(refused)).toMatchObject({ status: "failed", failure: { code: "nginx_rejected", operation: null, saved: false, message: "{}private-output-never-reflected" } });
  expect(hosts(f)).toEqual([]);
  f.reject(false);
  const late = await f.propose([newSite]), testing = join(f.config.dataDir, "nginx/testing");
  f.intercept((argv) => argv[0] === f.config.nginxBinary && f.files.readlink(testing) !== `gen-${CHECK_GENERATION}`
    ? Promise.resolve({ exitCode: 1, durationMs: 1, stdout: "", stderr: "[emerg] late", stdoutTruncated: false, stderrTruncated: false }) : undefined);
  expect(await f.carryOut(late)).toMatchObject({ status: "failed", failure: { code: "nginx_rejected", operation: null, saved: true, message: "[emerg] late" } });
  expect(hosts(f).length).toBe(1);
  expect((await f.read(late)).changes[0]!.subject.id).toBe(1);
}));

test("bans are lifted last; a ban that is already gone is fine, any other error is not", () => using(async (f) => {
  const ban = async (value: string) => { await f.ok(await f.administrator.request("/security/decisions", "POST", { value, type: "ban", duration: "1h", reason: "Test" }), 201); };
  await ban("203.0.113.50"); await ban("203.0.113.51"); await ban("203.0.113.52");
  const generationCount = generations(f).length, active = async () => (await f.areas.security.decisions.all()).map((item) => item.value);
  const id = await f.propose([{ type: "unban", address: "203.0.113.50" }]);
  expect((await f.read(id)).changes[0]).toMatchObject({ subject: { kind: "address", id: null, name: "203.0.113.50" }, risks: ["ban_lifted"] });
  expect(await active()).toContain("203.0.113.50");
  expect((await f.carryOut(id)).status).toBe("applied");
  expect(await active()).not.toContain("203.0.113.50");
  expect(generations(f).length).toBe(generationCount);
  expect(f.audit("security.decisions.unban")).toMatchObject([{ actor_type: "user", object_type: "security", diff: { value: "203.0.113.50" } }]);
  const gone = await f.propose([newSite, { type: "unban", address: "203.0.113.51" }]);
  await f.areas.security.decisions.unban({ value: "203.0.113.51" });
  expect((await f.carryOut(gone)).status).toBe("applied");
  const broken = await f.propose([{ type: "unban", address: "203.0.113.52" }, { type: "create_dead_host", host: { domainNames: ["gone.test"] } }]);
  f.areas.security.decisions.unban = () => Promise.reject(new Error("private diagnostics"));
  expect(await f.carryOut(broken)).toMatchObject({ status: "failed", failure: { code: "unban_failed", operation: 1, saved: true, message: "CrowdSec did not lift the ban" } });
  expect(f.db.query("SELECT id FROM dead_hosts").length).toBe(1);
}));

test("a WAF change reaches the WAF with the same apply, and its failure is reported as saved", () => using(async (f) => {
  const strictness = (paranoiaLevel: number) => [{ type: "update_settings", settings: { security: { paranoiaLevel } } }], calls = f.appsecCalls();
  expect((await f.carryOut(await f.propose(strictness(2)))).status).toBe("applied");
  expect(f.appsecCalls()).toBe(calls + 1);
  const id = await f.propose(strictness(3));
  f.rejectAppsec(true);
  expect(await f.carryOut(id)).toMatchObject({ status: "failed", failure: { code: "apply_failed", saved: true } });
  expect(f.areas.settings.read().security.paranoiaLevel).toBe(3);
}));

test("a changed stream refreshes the stream bans after the apply", () => using(async (f) => {
  let refreshed = 0; f.areas.security.streamBans.refresh = () => { refreshed++; return Promise.resolve(); };
  expect((await f.carryOut(await f.propose([newSite]))).status).toBe("applied");
  expect(refreshed).toBe(0);
  expect((await f.carryOut(await f.propose([{ type: "create_stream", host: { incomingPort: 5432, forwardingHost: "10.0.0.9", forwardingPort: 5432 } }]))).status).toBe("applied");
  expect(refreshed).toBe(1);
}));

test("an unexpected error ends the proposal and stays out of the answer", () => using(async (f) => {
  const id = await f.propose([newSite]), check = f.areas.engine.check.bind(f.areas.engine);
  f.areas.engine.check = () => Promise.reject(new Error("private diagnostics"));
  expect(await f.carryOut(id)).toMatchObject({ status: "failed", failure: { code: "apply_failed", saved: false, message: "Unexpected error; see the container log" } });
  f.areas.engine.check = check;
  expect((await f.carryOut(await f.propose([newSite]))).status).toBe("applied");
}));

test("a proposal expires after a day, and the state is written when it is read", () => using(async (f) => {
  const id = await f.propose([newSite]), pending = await f.read(id);
  expect(Date.parse(pending.expiresAt) - Date.parse(pending.createdAt)).toBe(DAY);
  f.advance(DAY - 1000);
  const admin = await f.identity("admin@example.test");
  expect(await f.ok(await admin.request(`/mcp/proposals/${id}`), 200)).toMatchObject({ status: "pending" });
  f.advance(1000);
  expect(await f.ok(await f.approve(id, admin), 409)).toMatchObject({ error: { message: "The proposal is expired" } });
  expect(f.db.query("SELECT status, finished_at FROM mcp_proposals")).toEqual([{ status: "expired", finished_at: pending.expiresAt }]);
  expect((await admin.request(`/mcp/proposals/${id}/reject`, "POST")).status).toBe(409);
  expect(hosts(f)).toEqual([]);
}));

test("proposals found in progress at start are closed with what the database knows", () => using(async (f) => {
  const early = await f.propose([newSite]), late = await f.propose([newSite]);
  f.db.execute("UPDATE mcp_proposals SET status = 'applying', decided_by = 'admin@example.test'");
  f.db.execute("UPDATE mcp_proposals SET committed = 1 WHERE id = ?", [late]);
  f.areas.proposals.startup();
  expect(await f.read(early)).toMatchObject({ status: "failed", failure: { code: "interrupted", operation: null, saved: false } });
  expect(await f.read(late)).toMatchObject({ status: "failed", failure: { code: "interrupted", operation: null, saved: true } });
  expect(f.audit("mcp.proposal.finish")).toMatchObject([{ actor_type: "system", object_id: early }, { actor_type: "system", object_id: late }]);
}));

test("a shutdown during an approval commits nothing more", () => using(async (f) => {
  await f.acme();
  const id = await f.propose([requestCertificate, newSite]);
  f.issue(() => { f.areas.proposals.close(); });
  await f.ok(await f.approve(id), 202); await f.areas.proposals.idle();
  expect([hosts(f), f.db.query("SELECT status, committed FROM mcp_proposals")]).toEqual([[], [{ status: "applying", committed: 0 }]]);
  f.areas.proposals.startup();
  expect(await f.read(id)).toMatchObject({ status: "failed", failure: { code: "interrupted", saved: false } });
}));

test("rejecting works while the assistant is off, approving does not", () => using(async (f) => {
  const id = await f.propose([newSite]), other = await f.propose([newSite]);
  await f.enable(false);
  expect((await f.approve(id)).status).toBe(409);
  expect((await f.read(id)).status).toBe("pending");
  expect(await f.ok(await f.administrator.request(`/mcp/proposals/${id}/reject`, "POST"), 200)).toMatchObject({ status: "rejected", decidedBy: "admin@example.test", failure: null });
  expect((await f.administrator.request(`/mcp/proposals/${id}/reject`, "POST")).status).toBe(409);
  expect((await f.administrator.request("/mcp/proposals/99/approve", "POST")).status).toBe(409);
  await f.enable();
  for (const path of ["/mcp/proposals/99/approve", "/mcp/proposals/99/reject"]) expect((await f.administrator.request(path, "POST")).status).toBe(404);
  expect((await f.administrator.request("/mcp/proposals/99")).status).toBe(404);
  expect((await f.approve(id)).status).toBe(409);
  expect((await f.carryOut(other)).status).toBe("applied");
}));

test("the list is newest first, filtered and paged, without reason or changes", () => using(async (f) => {
  for (let count = 0; count < 3; count++) await f.propose([newSite, { type: "create_dead_host", host: { domainNames: ["gone.test"] } }]);
  await f.ok(await f.administrator.request("/mcp/proposals/2/reject", "POST"), 200);
  const list = async (query: string) => ProposalPageSchema.parse(await f.ok(await f.administrator.request(`/mcp/proposals${query}`), 200));
  const page = await list("");
  expect([page.total, page.items.map((item) => item.id), page.items[0]!.operationCount, page.items[0]!.risks]).toEqual([3, [3, 2, 1], 2, ["service_exposed"]]);
  expect((await list("?status=pending")).items.map((item) => item.id)).toEqual([3, 1]);
  expect((await list("?page=2&perPage=2")).items.map((item) => item.id)).toEqual([1]);
  expect((await f.administrator.request("/mcp/proposals?status=unknown")).status).toBe(400);
  expect((await f.administrator.request("/mcp/proposals?other=1")).status).toBe(400);
}));

test("open proposals are limited, and old finished ones are deleted", () => using(async (f) => {
  for (let count = 0; count < PROPOSAL_LIMIT; count++) await f.propose([newSite]);
  const answer = await f.attempt([newSite]);
  expect([answer.isError, answer.content[0]!.text.startsWith(`${PROPOSAL_LIMIT} proposals are open already.`)]).toEqual([true, true]);
  await f.ok(await f.administrator.request("/mcp/proposals/1/reject", "POST"), 200);
  await f.propose([newSite]);
  f.advance(DAY); const later = f.token("later", ["mcp", "mcp_propose"]).token;
  expect(await f.propose([newSite], later)).toBe(PROPOSAL_LIMIT + 2);
  f.advance(90 * DAY + 1000);
  const last = await f.propose([newSite], f.token("last", ["mcp", "mcp_propose"]).token);
  expect(z.array(z.object({ id: z.number() })).parse(f.db.query("SELECT id FROM mcp_proposals")).map((row) => row.id)).toEqual([PROPOSAL_LIMIT + 2, last]);
}));

test("proposals nobody decided on are kept up to a limit, so an assistant cannot fill the disk", () => using(async (f) => {
  const id = await f.propose([newSite]), columns = "token_id, token_name, user_id, title, reason, operations, changes, status, created_at, expires_at, finished_at";
  f.db.execute("UPDATE mcp_proposals SET status = 'rejected', finished_at = created_at");
  for (let count = 0; count < KEEP_UNDECIDED + 5; count++) f.db.execute(`INSERT INTO mcp_proposals (${columns}) SELECT ${columns.replace("status", "'cancelled'")} FROM mcp_proposals WHERE id = ?`, [id]);
  await f.propose([newSite]);
  expect(f.db.query("SELECT status, count(*) AS total, min(id) AS first FROM mcp_proposals GROUP BY status ORDER BY status")).toEqual([
    { status: "cancelled", total: KEEP_UNDECIDED, first: id + 6 }, { status: "pending", total: 1, first: id + KEEP_UNDECIDED + 6 }, { status: "rejected", total: 1, first: id }]);
}));
