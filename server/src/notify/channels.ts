import { ChannelInputSchema, ChannelPatchSchema, ChannelSchema, ChannelsSchema, z } from "@npc/shared";
import type { Channel, NotificationsSettings } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SecretBox } from "../adapters/secrets";
import { ApiError } from "../hosts/http";
import { atomic, parse } from "./common";

const Row = z.object({ id: z.number(), kind: z.string(), name: z.string(), enabled: z.number(), config: z.string(),
  secret_enc: z.string().nullable(), threshold: z.string(), digest_hour: z.number(), quiet_from: z.number().nullable(),
  quiet_to: z.number().nullable(), routing: z.string(), last_test_at: z.string().nullable(), last_test_ok: z.number().nullable(),
  created_at: z.string(), updated_at: z.string() });
const context = (id: number) => `notifications.channel.${id}`;
const token = /^\d{6,12}:[A-Za-z0-9_-]{30,64}$/;
function publicChannel(row: z.infer<typeof Row>): Channel {
  return ChannelSchema.parse({ id: row.id, kind: row.kind, name: row.name, enabled: !!row.enabled,
    config: JSON.parse(row.config) as unknown, threshold: row.threshold, digestHour: row.digest_hour,
    quietFrom: row.quiet_from, quietTo: row.quiet_to, routing: JSON.parse(row.routing) as unknown,
    hasSecret: row.secret_enc !== null, lastTestAt: row.last_test_at, lastTestOk: row.last_test_ok === null ? null : !!row.last_test_ok,
    createdAt: row.created_at, updatedAt: row.updated_at });
}
function validateSecret(channel: Channel, secret: string | null): void {
  if (secret !== null && (channel.kind === "telegram" ? !token.test(secret) : secret.length < 1 || secret.length > 1024))
    throw new ApiError(422, "validation", "Invalid channel credentials");
  if (channel.enabled && secret === null && (channel.kind === "telegram" || channel.config.username !== null))
    throw new ApiError(422, "validation", "Channel credentials required");
  if (channel.kind === "email" && ((channel.config.port === 465 && channel.config.security !== "tls") ||
    (channel.config.port === 587 && channel.config.security !== "starttls")))
    throw new ApiError(422, "validation", "SMTP port and TLS mode disagree");
}
export function createChannels(deps: { db: DatabaseConnection; secrets: SecretBox; now: () => Date;
  settings: () => NotificationsSettings; changed?: () => void }) {
  const row = (id: number) => {
    const found = Row.nullable().parse(deps.db.query("SELECT * FROM notification_channels WHERE id = ?", [id])[0] ?? null);
    if (!found) throw new ApiError(404, "not_found", "Notification channel not found");
    return found;
  };
  const get = (id: number) => publicChannel(row(id));
  const secret = (id: number) => { const value = row(id).secret_enc; return value === null ? null : deps.secrets.open(value, context(id)); };
  const list = () => ChannelsSchema.parse({ items: Row.array().parse(deps.db.query("SELECT * FROM notification_channels ORDER BY id")).map(publicChannel) });
  return { get, list, secret,
    defaults: () => ({ threshold: deps.settings().defaultThreshold }),
    create(value: unknown, audit: (item: Channel) => void = () => {}) {
      const input = parse(ChannelInputSchema, value);
      const item = atomic(deps.db, () => {
        if (list().items.length >= 50) throw new ApiError(422, "validation", "At most 50 notification channels are allowed");
        const stamp = deps.now().toISOString();
        const { secret: credential, ...fields } = input;
        const candidate = parse(ChannelSchema, { ...fields, id: 1, hasSecret: credential !== undefined,
          lastTestAt: null, lastTestOk: null, createdAt: stamp, updatedAt: stamp });
        validateSecret(candidate, input.secret ?? null);
        deps.db.execute(`INSERT INTO notification_channels(kind, name, enabled, config, threshold, digest_hour, quiet_from, quiet_to, routing, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, [input.kind, input.name, +input.enabled, JSON.stringify(input.config), input.threshold,
          input.digestHour, input.quietFrom, input.quietTo, JSON.stringify(input.routing), stamp, stamp]);
        const id = z.object({ id: z.number() }).parse(deps.db.query("SELECT last_insert_rowid() AS id")[0]).id;
        if (input.secret !== undefined) deps.db.execute("UPDATE notification_channels SET secret_enc = ? WHERE id = ?", [deps.secrets.seal(input.secret, context(id)), id]);
        const result = get(id); audit(result); return result;
      });
      deps.changed?.(); return item;
    },
    patch(id: number, value: unknown, audit: (item: Channel) => void = () => {}) {
      const patch = parse(ChannelPatchSchema, value);
      const item = atomic(deps.db, () => {
        const before = get(id); const { secret: replacement, ...fields } = patch;
        const effective = replacement === undefined ? secret(id) : replacement;
        const result = parse(ChannelSchema, { ...before, ...fields, hasSecret: effective !== null, updatedAt: deps.now().toISOString() });
        validateSecret(result, effective);
        const sealed = replacement === undefined ? row(id).secret_enc : effective === null ? null : deps.secrets.seal(effective, context(id));
        deps.db.execute(`UPDATE notification_channels SET name = ?, enabled = ?, config = ?, secret_enc = ?, threshold = ?, digest_hour = ?,
          quiet_from = ?, quiet_to = ?, routing = ?, updated_at = ? WHERE id = ?`, [result.name, +result.enabled, JSON.stringify(result.config), sealed,
          result.threshold, result.digestHour, result.quietFrom, result.quietTo, JSON.stringify(result.routing), result.updatedAt, id]);
        if (replacement !== undefined || patch.config !== undefined) deps.db.execute(
          "UPDATE outbox SET next_attempt_at = ? WHERE channel_id = ? AND status = 'queued'", [result.updatedAt, id]);
        audit(result); return result;
      });
      deps.changed?.(); return item;
    },
    remove(id: number, audit: () => void = () => {}) {
      atomic(deps.db, () => { row(id); deps.db.execute("DELETE FROM notification_channels WHERE id = ?", [id]); audit(); }); deps.changed?.();
    },
    tested(id: number, ok: boolean, at: string) {
      deps.db.execute("UPDATE notification_channels SET last_test_at = ?, last_test_ok = ?, updated_at = ? WHERE id = ?", [at, +ok, at, id]);
    },
  };
}
export type Channels = ReturnType<typeof createChannels>;
