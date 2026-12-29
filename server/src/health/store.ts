import { DomainNames, ForwardHost, ForwardSchemeSchema, HealthCheckPath, HealthKindSchema, IdSchema, IpAddress, Port, TimestampSchema, z } from "@npc/shared";
import type { HealthKind } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { HealthTarget } from "./probe";

export interface StoredHealth { state: "up" | "down"; since: string }
export const healthKey = (kind: HealthKind, id: number): string => `${kind}:${id}`;
const isIp = (value: string) => IpAddress.safeParse(value).success;
const authority = (host: string, port: number) => `${host.includes(":") ? `[${host}]` : host}:${port}`;
export const targetText = (target: HealthTarget): string => {
  const place = authority(target.address, target.port);
  return target.kind === "proxy" ? `${target.scheme}://${place}${target.path.split("?")[0]!}` : place;
};

const ProxyRow = z.object({ id: IdSchema, domain_names: z.string(), forward_scheme: ForwardSchemeSchema, forward_host: ForwardHost, forward_port: Port, health_check_path: HealthCheckPath });
const StreamRow = z.object({ id: IdSchema, incoming_port: Port, forwarding_host: ForwardHost, forwarding_port: Port });
const StateRow = z.object({ kind: HealthKindSchema, host_id: IdSchema, state: z.enum(["up", "down"]), since: TimestampSchema });

export function createHealthStore(db: DatabaseConnection) {
  return {
    targets(): HealthTarget[] {
      const proxies = ProxyRow.array().parse(db.query(`SELECT id, domain_names, forward_scheme, forward_host, forward_port, health_check_path
        FROM proxy_hosts WHERE enabled = 1 AND health_check = 1 ORDER BY id`)).map((row): HealthTarget => {
        const domains = DomainNames.parse(JSON.parse(row.domain_names) as unknown);
        return { kind: "proxy", id: row.id, name: domains[0]!, scheme: row.forward_scheme, address: row.forward_host, port: row.forward_port, path: row.health_check_path,
          hostHeader: domains.find((name) => !name.startsWith("*.")) ?? null, serverName: isIp(row.forward_host) ? null : row.forward_host };
      });
      const streams = StreamRow.array().parse(db.query(`SELECT id, incoming_port, forwarding_host, forwarding_port
        FROM streams WHERE enabled = 1 AND health_check = 1 AND tcp_forwarding = 1 ORDER BY id`)).map((row): HealthTarget => ({
        kind: "stream", id: row.id, name: String(row.incoming_port), address: row.forwarding_host, port: row.forwarding_port }));
      return [...proxies, ...streams];
    },
    states(): Map<string, StoredHealth> {
      return new Map(StateRow.array().parse(db.query("SELECT kind, host_id, state, since FROM host_health"))
        .map((row) => [healthKey(row.kind, row.host_id), { state: row.state, since: row.since }]));
    },
    save(target: Pick<HealthTarget, "kind" | "id">, value: StoredHealth): void {
      db.execute(`INSERT INTO host_health(kind, host_id, state, since) VALUES (?, ?, ?, ?)
        ON CONFLICT(kind, host_id) DO UPDATE SET state = excluded.state, since = excluded.since`, [target.kind, target.id, value.state, value.since]);
    },
    remove(kind: HealthKind, id: number): void { db.execute("DELETE FROM host_health WHERE kind = ? AND host_id = ?", [kind, id]); },
  };
}
export type HealthStore = ReturnType<typeof createHealthStore>;
