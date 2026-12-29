import { join } from "node:path";
import { CertificateMutationResponseSchema, ProposalSchema, z } from "@npc/shared";
import type { ProposalOperation } from "@npc/shared";
import { certificatePem, chainPem, custom, privateKeyPem, result } from "../certs/testing/fixture";
import { mcpFixture } from "../mcp/testing";

export const site = { domainNames: ["shop.test"], forwardScheme: "http" as const, forwardHost: "10.0.0.5", forwardPort: 3000 };
export const newSite: ProposalOperation = { type: "create_proxy_host", host: site };
const CreatedSchema = z.object({ item: z.object({ id: z.number() }) });

export async function proposalFixture() {
  const f = await mcpFixture();
  await f.enable();
  const secret = f.token("assistant", ["mcp", "mcp_propose"]).token, admin = f.administrator;
  const ok = async (response: Response, status: number): Promise<unknown> => {
    const body: unknown = await response.json();
    if (response.status !== status) throw new Error(`${response.status} ${JSON.stringify(body)}`);
    return body;
  };
  const input = (operations: readonly unknown[], title = "Test") => ({ title, reason: "Because", operations });
  const attempt = (operations: readonly unknown[], token = secret) => f.call(token, "propose_changes", input(operations));
  const propose = async (operations: readonly unknown[], token = secret) => {
    const answer = await attempt(operations, token);
    if (answer.isError) throw new Error(answer.content[0]?.text);
    return z.object({ id: z.number() }).parse(answer.structuredContent).id;
  };
  const read = async (id: number) => ProposalSchema.parse(await ok(await admin.request(`/mcp/proposals/${id}`), 200));
  const approve = (id: number, client = admin) => client.request(`/mcp/proposals/${id}/approve`, "POST");
  const carryOut = async (id: number) => { await ok(await approve(id), 202); await f.areas.proposals.idle(); return read(id); };
  const create = async (path: string, body: unknown) => CreatedSchema.parse(await ok(await admin.request(path, "POST", body), 201)).item.id;
  const certificate = async () => CertificateMutationResponseSchema.parse(await ok(await admin.request("/certificates", "POST", custom), 201)).item.id;
  const acme = async () => { await ok(await admin.request("/settings", "PATCH", { acme: { email: "acme@example.test", tosAcceptedAt: f.now().toISOString() } }), 200); };
  const issue = (during: (argv: readonly string[]) => Promise<void> | void = () => {}, exitCode = 0) => {
    f.intercept((argv) => argv[0] !== f.config.legoBinary ? undefined : (async () => {
      await during(argv);
      if (exitCode) return { ...result, exitCode, stderr: "urn:ietf:params:acme:error:unauthorized" };
      const directory = join(f.config.dataDir, "acme/certificates"), prefix = join(directory, z.string().parse(argv[argv.indexOf("-d") + 1]));
      f.files.mkdir(directory);
      f.files.writeText(`${prefix}.crt`, certificatePem + chainPem); f.files.writeText(`${prefix}.key`, privateKeyPem); f.files.writeText(`${prefix}.issuer.crt`, chainPem);
      return result;
    })());
  };
  const audit = (action: string) => f.db.query<{ actor_type: string; actor_label: string; object_type: string; object_id: number | null; diff: string }>(
    "SELECT actor_type, actor_label, object_type, object_id, diff FROM audit_log WHERE action = ? ORDER BY id", [action]).map((row) => ({ ...row, diff: JSON.parse(row.diff) as Record<string, unknown> }));
  const dump = (without: readonly string[] = []) => Object.fromEntries(f.db.query<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
    .filter(({ name }) => !without.includes(name)).map(({ name }) => [name, f.db.query(`SELECT * FROM "${name}"`)]));
  const tree = (directory = join(f.config.dataDir, "nginx")): Record<string, string> => Object.fromEntries(f.files.list(directory).sort().flatMap((name): [string, string][] => {
    const path = join(directory, name);
    if (name === "current" || name === "testing") return [[path, `-> ${f.files.readlink(path)}`]];
    try { f.files.exists(path, "directory"); return Object.entries(tree(path)); } catch { return [[path, f.files.readText(path)]]; }
  }));
  return { ...f, secret, ok, input, attempt, propose, read, approve, carryOut, create, certificate, acme, issue, audit, dump, tree };
}
export type ProposalFixture = Awaited<ReturnType<typeof proposalFixture>>;
