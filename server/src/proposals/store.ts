import { IdSchema, ProposalChangeSchema, ProposalFailureSchema, ProposalOperationSchema, ProposalStatusSchema, TimestampSchema, z } from "@npc/shared";
import type { ProposalChange, ProposalFailure, ProposalOperation, ProposalStatus } from "@npc/shared";
import type { DatabaseConnection, SqlValue } from "../adapters/sqlite";
import { CreatedHostSchema } from "./run";
import type { CreatedHost } from "./run";

const json = <T extends z.ZodType>(schema: T) => z.string().transform((value) => JSON.parse(value) as unknown).pipe(schema);
const RowSchema = z.strictObject({
  id: IdSchema, token_id: IdSchema, token_name: z.string(), user_id: IdSchema, title: z.string(), reason: z.string(),
  operations: json(z.array(ProposalOperationSchema)), changes: json(z.array(ProposalChangeSchema)), status: ProposalStatusSchema,
  created_at: TimestampSchema, expires_at: TimestampSchema, decided_at: TimestampSchema.nullable(), decided_by_id: IdSchema.nullable(), decided_by: z.string().nullable(),
  finished_at: TimestampSchema.nullable(), committed: z.union([z.literal(0), z.literal(1)]).transform((value) => value === 1),
  created_hosts: json(z.array(CreatedHostSchema)), failure: json(ProposalFailureSchema).nullable(),
});
export type StoredProposal = z.infer<typeof RowSchema>;
export interface NewProposal {
  tokenId: number; tokenName: string; userId: number; title: string; reason: string; operations: readonly ProposalOperation[]; changes: readonly ProposalChange[]; createdAt: string; expiresAt: string;
}

export function createProposalStore(db: DatabaseConnection) {
  const count = (where: string, values: SqlValue[] = []) => z.object({ total: z.number().int().nonnegative() }).parse(db.query(`SELECT count(*) AS total FROM mcp_proposals ${where}`, values)[0]).total;
  const changed = (sql: string, values: SqlValue[]) => db.query(`${sql} RETURNING id`, values).length > 0;
  return {
    get(id: number): StoredProposal | null {
      const row = db.query("SELECT * FROM mcp_proposals WHERE id = ?", [IdSchema.parse(id)])[0];
      return row ? RowSchema.parse(row) : null;
    },
    list(query: { page: number; perPage: number; status?: ProposalStatus | undefined }): { items: StoredProposal[]; total: number } {
      const where = query.status === undefined ? "" : "WHERE status = ?", values = query.status === undefined ? [] : [query.status];
      return { total: count(where, values), items: db.query(`SELECT * FROM mcp_proposals ${where} ORDER BY id DESC LIMIT ? OFFSET ?`,
        [...values, query.perPage, (query.page - 1) * query.perPage]).map((row) => RowSchema.parse(row)) };
    },
    open: () => count("WHERE status IN ('pending','applying')"),
    insert(proposal: NewProposal): number {
      return IdSchema.parse(db.query(`INSERT INTO mcp_proposals (token_id, token_name, user_id, title, reason, operations, changes, status, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?) RETURNING id`, [proposal.tokenId, proposal.tokenName, proposal.userId, proposal.title, proposal.reason,
        JSON.stringify(proposal.operations), JSON.stringify(proposal.changes), proposal.createdAt, proposal.expiresAt])[0]?.id);
    },
    expire(now: string): void {
      db.execute("UPDATE mcp_proposals SET status = 'expired', finished_at = expires_at WHERE status = 'pending' AND expires_at <= ?", [now]);
    },
    decide(id: number, status: "applying" | "rejected", by: { id: number; label: string }, now: string): boolean {
      return changed(`UPDATE mcp_proposals SET status = ?, decided_at = ?, decided_by_id = ?, decided_by = ?, finished_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?`,
        [status, now, by.id, by.label, status === "applying" ? null : now, id, now]);
    },
    cancel(id: number, now: string): boolean {
      return changed("UPDATE mcp_proposals SET status = 'cancelled', finished_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?", [now, id, now]);
    },
    commit(id: number, created: readonly CreatedHost[]): void {
      if (!changed("UPDATE mcp_proposals SET committed = 1, created_hosts = ? WHERE id = ? AND status = 'applying'", [JSON.stringify(created), id])) throw new Error("Proposal is not being applied");
    },
    finish(id: number, status: "applied" | "failed" | "outdated", failure: ProposalFailure | null, now: string): boolean {
      return changed("UPDATE mcp_proposals SET status = ?, failure = ?, finished_at = ? WHERE id = ? AND status = 'applying'", [status, failure === null ? null : JSON.stringify(failure), now, id]);
    },
    applying: (except: number | null): StoredProposal[] => db.query("SELECT * FROM mcp_proposals WHERE status = 'applying' AND id != ? ORDER BY id", [except ?? 0]).map((row) => RowSchema.parse(row)),
    prune(before: string, undecided: number): void {
      db.execute("DELETE FROM mcp_proposals WHERE status NOT IN ('pending','applying') AND finished_at < ?", [before]);
      db.execute(`DELETE FROM mcp_proposals WHERE status IN ('cancelled','expired') AND id NOT IN
        (SELECT id FROM mcp_proposals WHERE status IN ('cancelled','expired') ORDER BY id DESC LIMIT ?)`, [undecided]);
    },
  };
}
