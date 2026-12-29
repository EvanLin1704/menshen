import type { UserRow } from "../users";
import { emitSafely, loginNewAdminIp } from "../events/emitters";
import type { AuditRecord, AuditService, AuthDependencies } from "./types";
import { iso } from "./common";

export function recordSuccessfulLogin(deps: AuthDependencies, audit: AuditService, user: UserRow,
  meta: Pick<AuditRecord, "ip" | "requestId">, summary: string): void {
  emitSafely(deps.events, deps.logger, () => {
    if (user.role !== "admin" || !meta.ip || deps.loginAnomalies?.() === false) return;
    const seen = deps.db.query("SELECT 1 FROM audit_log WHERE action = 'auth.login' AND actor_type = 'user' AND actor_id = ? AND ip = ? AND ts >= ? AND ts <= ? LIMIT 1",
      [user.id, meta.ip, iso(deps.now() - 30 * 86_400_000), iso(deps.now())]);
    if (!seen.length) return loginNewAdminIp(user, meta.ip);
  });
  audit.record({ actor: { kind: "user", userId: user.id, role: user.role, label: user.email }, action: "auth.login",
    objectType: "user", objectId: user.id, summary, ...meta });
}
