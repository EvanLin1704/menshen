import sql from "../../migrations/0004_nginx_hosts.sql" with { type: "text" };
import securitySql from "../../migrations/0006_security.sql" with { type: "text" };
import certificatesSql from "../../migrations/0003_certificates.sql" with { type: "text" };
import streamProtectionSql from "../../migrations/0015_stream_protection.sql" with { type: "text" };
import wafTuningSql from "../../migrations/0017_waf_tuning.sql" with { type: "text" };
import healthChecksSql from "../../migrations/0021_health_checks.sql" with { type: "text" };
import type { DatabaseConnection } from "../adapters/sqlite";

export function migrateNginx(db: DatabaseConnection): void {
  db.migrate([{ name: "0003_certificates.sql", sql: certificatesSql }]);
  db.migrate([{ name: "0004_nginx_hosts.sql", sql }, { name: "0006_security.sql", sql: securitySql }]);
  db.migrate([{ name: "0015_stream_protection.sql", sql: streamProtectionSql }]);
  db.migrate([{ name: "0017_waf_tuning.sql", sql: wafTuningSql }]);
  db.migrate([{ name: "0021_health_checks.sql", sql: healthChecksSql }]);
}
