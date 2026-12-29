import { isDeepStrictEqual } from "node:util";
import { PROPOSAL_HOURS, PROPOSAL_LIMIT, ProposalInputSchema, ProposalPageSchema, ProposalSchema, ProposalSummarySchema } from "@npc/shared";
import type { Proposal, ProposalFailure, ProposalInput, ProposalOperation, ProposalStatus } from "@npc/shared";
import type { Logger } from "../adapters/logger";
import type { DatabaseConnection } from "../adapters/sqlite";
import { PrincipalSchema, transaction } from "../auth";
import type { Principal } from "../auth";
import { CertificateError } from "../certs";
import { ApiError, engineActor } from "../hosts/http";
import type { WriteMeta } from "../hosts/service";
import type { ConfigEngine } from "../nginx/engine";
import type { SecurityArea } from "../security/area";
import { OperationRejected, certificateRequest, createRunner } from "./run";
import type { CreatedHost, RunResult, RunnerServices } from "./run";
import { collectRisks } from "./risks";
import { createProposalStore } from "./store";
import type { StoredProposal } from "./store";

const HOUR = 3_600_000;
const KEEP_DAYS = 90;
export const KEEP_UNDECIDED = 200;
const MESSAGE_LIMIT = 4000;
export interface ProposalCaller extends WriteMeta { principal: Principal; tokenId: number; tokenName: string }
export interface ProposalView { proposal: Proposal; createdHosts: CreatedHost[] }
export interface ProposalServices extends Omit<RunnerServices, "exclusions"> {
  db: DatabaseConnection; engine: Pick<ConfigEngine, "apply" | "check">; security: Pick<SecurityArea, "decisions" | "exclusions" | "streamBans">;
  administrator(id: number): Principal | null; now: () => Date; logger: Logger;
}
export class ProposalRefused extends Error {}
class Stopped extends Error {
  constructor(readonly status: "failed" | "outdated", readonly code: ProposalFailure["code"] = "apply_failed", message = "", readonly operation: number | null = null) { super(message); }
}
const system: Principal = { kind: "system", role: "admin", label: "startup" };
const refusal = (error: unknown, fallback: string) => error instanceof ApiError || error instanceof CertificateError ? error.message : fallback;

export function createProposalsArea(deps: ProposalServices) {
  const { db, engine, settings, security, certificates, audit, logger } = deps;
  const store = createProposalStore(db), run = createRunner({ ...deps, exclusions: security.exclusions });
  const time = () => deps.now().toISOString();
  let running: number | null = null, work: Promise<void> = Promise.resolve(), closed = false;

  const record = (actor: Principal, action: "create" | "approve" | "reject" | "cancel" | "finish", proposal: { id: number; tokenName: string }, meta: WriteMeta, extra: Record<string, unknown> = {}) => {
    audit.record({ actor, action: `mcp.proposal.${action}`, objectType: "mcp", objectId: proposal.id, summary: `MCP proposal ${action}`, diff: { name: proposal.tokenName, ...extra },
      ...(meta.ip === undefined ? {} : { ip: meta.ip }), ...(meta.requestId === undefined ? {} : { requestId: meta.requestId }) });
  };
  const finish = (proposal: StoredProposal, actor: Principal, meta: WriteMeta, status: "applied" | "failed" | "outdated", stop?: { code: ProposalFailure["code"]; operation: number | null; message: string }) => transaction(db, () => {
    const failure = stop === undefined ? null : { code: stop.code, operation: stop.operation, saved: store.get(proposal.id)?.committed ?? false, message: stop.message.slice(0, MESSAGE_LIMIT) };
    if (!store.finish(proposal.id, status, failure, time())) return;
    record(actor, "finish", { id: proposal.id, tokenName: proposal.token_name }, meta, { outcome: status, ...(failure === null ? {} : { code: failure.code, operation: failure.operation, saved: failure.saved }) });
  });
  const settle = () => {
    store.expire(time());
    for (const proposal of store.applying(running)) finish(proposal, system, {}, "failed", { code: "interrupted", operation: null, message: "" });
  };
  const heading = (row: StoredProposal) => ({ id: row.id, status: row.status, title: row.title, tokenName: row.token_name, createdAt: row.created_at, expiresAt: row.expires_at,
    decidedAt: row.decided_at, decidedBy: row.decided_by, finishedAt: row.finished_at });
  const view = (row: StoredProposal): ProposalView => ({
    proposal: ProposalSchema.parse({ ...heading(row), reason: row.reason, failure: row.failure,
      changes: row.changes.map((change) => ({ ...change, subject: { ...change.subject, id: change.subject.id ?? row.created_hosts.find((host) => host.operation === change.operation)?.id ?? null } })) }),
    createdHosts: row.created_hosts,
  });
  const required = (id: number): StoredProposal => {
    const row = store.get(id);
    if (!row) throw new ApiError(404, "not_found", "Proposal not found");
    return row;
  };
  const administrator = (actor: Principal): Principal & { userId: number } => {
    const principal = PrincipalSchema.parse(actor);
    if (principal.kind !== "user" || principal.role !== "admin" || principal.userId === undefined) throw new ApiError(403, "forbidden", "Forbidden");
    return { ...principal, userId: principal.userId };
  };
  const pending = (row: StoredProposal) => { if (row.status !== "pending") throw new ApiError(409, "conflict", `The proposal is ${row.status}`); };

  const execute = async (proposal: StoredProposal, approver: Principal & { userId: number }, meta: WriteMeta): Promise<void> => {
    const numbered = proposal.operations.map((operation, index) => ({ operation, number: index + 1 })), issued = new Map<number, number>();
    const authorized = (): Principal => {
      if (closed) throw new Error("Proposals area is closed");
      const actor = deps.administrator(approver.userId);
      if (!actor) throw new Stopped("failed", "not_authorized");
      return actor;
    };
    const perform = (actor: Principal): RunResult => {
      let result: RunResult;
      try { result = run({ proposalId: proposal.id, operations: proposal.operations, actor, meta, issued }); }
      catch (error) {
        if (!(error instanceof OperationRejected)) throw error;
        throw error.unchanged ? new Stopped("outdated") : new Stopped("failed", "operation_rejected", error.reason, error.operation);
      }
      if (!isDeepStrictEqual(result.changes, proposal.changes)) throw new Stopped("outdated");
      return result;
    };
    const check = await engine.check(() => perform(authorized()));
    if (!check.accepted) throw new Stopped("failed", "nginx_rejected", check.output);
    for (const { operation, number } of numbered) {
      if (operation.type !== "request_certificate") continue;
      const actor = authorized();
      let item;
      try { item = await certificates.service.request(certificateRequest(operation), actor); }
      catch (error) { throw new Stopped("failed", "certificate_failed", refusal(error, "The certificate request failed"), number); }
      audit.record({ actor, action: "certificates.post", objectType: "certificates", objectId: item.id, summary: "Certificate area operation completed", diff: { operation: "post" }, ...meta });
      if (item.status !== "issued") throw new Stopped("failed", "certificate_failed", item.lastError ?? "", number);
      issued.set(number, item.id);
    }
    const actor = authorized();
    const result = transaction(db, () => {
      const result = perform(actor);
      if (result.writes) store.commit(proposal.id, result.created);
      return result;
    });
    if (result.writes) {
      settings.announce(result.sections);
      const applied = await engine.apply("proposal", engineActor(actor));
      if (applied.status === "failed" && applied.error === "nginx_rejected") throw new Stopped("failed", "nginx_rejected", applied.nginxTestOutput ?? "");
      if (applied.status === "failed" || applied.status === "rolled_back") throw new Stopped("failed", "apply_failed", applied.error ?? "");
      if (result.streams) await security.streamBans.refresh();
    }
    for (const { operation, number } of numbered) {
      if (operation.type !== "unban") continue;
      try { await security.decisions.unban({ value: operation.address }); }
      catch (error) {
        if (error instanceof ApiError && error.status === 404) continue;
        throw new Stopped("failed", "unban_failed", refusal(error, "CrowdSec did not lift the ban"), number);
      }
      audit.record({ actor, action: "security.decisions.unban", objectType: "security", summary: "Address unbanned", diff: { value: operation.address }, ...meta });
    }
  };
  const carryOut = async (proposal: StoredProposal, actor: Principal & { userId: number }, meta: WriteMeta): Promise<void> => {
    try {
      try { await execute(proposal, actor, meta); finish(proposal, actor, meta, "applied"); }
      catch (error) {
        if (closed) return;
        if (error instanceof Stopped) finish(proposal, actor, meta, error.status, error.status === "failed" ? error : undefined);
        else {
          logger.error("Proposal failed unexpectedly", { proposalId: proposal.id, error: String(error) });
          finish(proposal, actor, meta, "failed", { code: "apply_failed", operation: null, message: "Unexpected error; see the container log" });
        }
      }
    } catch (error) { logger.error("Proposal outcome was not recorded", { proposalId: proposal.id, error: String(error) }); }
    finally { running = null; }
  };
  const checkBans = async (operations: readonly ProposalOperation[]) => {
    const wanted = operations.flatMap((operation, index) => operation.type === "unban" ? [{ address: operation.address, number: index + 1 }] : []);
    if (!wanted.length) return;
    let active: Set<string>;
    try { active = new Set((await security.decisions.all()).map((decision) => decision.value)); }
    catch { throw new ProposalRefused("CrowdSec cannot be reached, so the bans cannot be checked. Try again later."); }
    for (const { address, number } of wanted) if (!active.has(address)) throw new ProposalRefused(new OperationRejected(number, "unban", "There is no active ban for exactly this address").message);
  };
  const ensureRoom = () => { if (store.open() >= PROPOSAL_LIMIT) throw new ProposalRefused(`${PROPOSAL_LIMIT} proposals are open already. The administrator decides on them first, or you withdraw one with cancel_proposal.`); };
  const own = (id: number, caller: ProposalCaller): StoredProposal | null => { settle(); const row = store.get(id); return row && row.token_id === caller.tokenId ? row : null; };

  return {
    startup(): void { settle(); },
    close(): void { closed = true; },
    idle: (): Promise<void> => work,
    async create(input: ProposalInput, caller: ProposalCaller): Promise<ProposalView> {
      const data = ProposalInputSchema.parse(input), owner = PrincipalSchema.parse(caller.principal), userId = owner.userId;
      if (owner.kind !== "api_token" || owner.role !== "admin" || userId === undefined) throw new ApiError(403, "forbidden", "Forbidden");
      settle();
      store.prune(new Date(deps.now().getTime() - KEEP_DAYS * 24 * HOUR).toISOString(), KEEP_UNDECIDED);
      ensureRoom();
      await checkBans(data.operations);
      const actor: Principal = { kind: "api_token", userId, role: owner.role, label: owner.label, tokenScopes: ["read", "write"] };
      let check;
      try { check = await engine.check(() => run({ proposalId: 0, operations: data.operations, actor, meta: {} })); }
      catch (error) { throw error instanceof OperationRejected ? new ProposalRefused(error.message) : error; }
      if (!check.accepted) throw new ProposalRefused("nginx does not accept the configuration that these operations would result in. Nothing was saved.");
      const { changes } = check.value, at = deps.now();
      return transaction(db, () => {
        ensureRoom();
        const id = store.insert({ tokenId: caller.tokenId, tokenName: caller.tokenName, userId, title: data.title, reason: data.reason, operations: data.operations, changes,
          createdAt: at.toISOString(), expiresAt: new Date(at.getTime() + PROPOSAL_HOURS * HOUR).toISOString() });
        record(owner, "create", { id, tokenName: caller.tokenName }, caller, { operations: changes.map((change) => change.type), risks: collectRisks(changes.flatMap((change) => change.risks)) });
        return view(required(id));
      });
    },
    find(id: number, caller: ProposalCaller): ProposalView | null { const row = own(id, caller); return row && view(row); },
    cancel(id: number, caller: ProposalCaller): ProposalView | null {
      const row = own(id, caller);
      if (!row) return null;
      return transaction(db, () => {
        if (!store.cancel(id, time())) throw new ProposalRefused(`Only a pending proposal can be withdrawn; this one is ${row.status}.`);
        record(caller.principal, "cancel", { id, tokenName: row.token_name }, caller);
        return view(required(id));
      });
    },
    list(query: { page: number; perPage: number; status?: ProposalStatus | undefined }) {
      settle();
      const { items, total } = store.list(query);
      return ProposalPageSchema.parse({ page: query.page, perPage: query.perPage, total, items: items.map((row) =>
        ProposalSummarySchema.parse({ ...heading(row), operationCount: row.changes.length, risks: collectRisks(row.changes.flatMap((change) => change.risks)) })) });
    },
    get(id: number): Proposal { settle(); return view(required(id)).proposal; },
    approve(id: number, actor: Principal, meta: WriteMeta): Proposal {
      const approver = administrator(actor);
      settle();
      if (!settings.read().mcp.enabled) throw new ApiError(409, "conflict", "The AI assistant is turned off");
      const row = required(id);
      pending(row);
      if (closed || running !== null) throw new ApiError(409, "conflict", "Another proposal is being applied");
      transaction(db, () => {
        if (!store.decide(id, "applying", { id: approver.userId, label: approver.label }, time())) throw new ApiError(409, "conflict", "The proposal is no longer pending");
        record(approver, "approve", { id, tokenName: row.token_name }, meta);
      });
      running = id;
      work = carryOut(row, approver, meta);
      return view(required(id)).proposal;
    },
    reject(id: number, actor: Principal, meta: WriteMeta): Proposal {
      const decider = administrator(actor);
      settle();
      const row = required(id);
      pending(row);
      transaction(db, () => {
        if (!store.decide(id, "rejected", { id: decider.userId, label: decider.label }, time())) throw new ApiError(409, "conflict", "The proposal is no longer pending");
        record(decider, "reject", { id, tokenName: row.token_name }, meta);
      });
      return view(required(id)).proposal;
    },
  };
}
export type ProposalsArea = ReturnType<typeof createProposalsArea>;
