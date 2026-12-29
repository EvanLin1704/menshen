import { z, DnsCredentialSchema, DnsCredentialInputSchema, DnsCredentialTestResultSchema, IdSchema, PageQuerySchema, DnsCredentialPageSchema } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { SecretBox } from "../adapters/secrets";
import { authorize, ownerId, CertificateError } from "./types";
import type { Principal } from "./types";
import { readBoundedText } from "./bounded-body";

const RowSchema = z.strictObject({ id: IdSchema, name: z.string(), provider: z.literal("cloudflare"), secret_enc: z.string(),
  owner_user_id: IdSchema, created_at: z.string(), updated_at: z.string() });
const VerifySchema = z.object({ success: z.boolean(), result: z.object({ status: z.string() }).nullish() });
export async function testCloudflareToken(token: string, fetcher: typeof fetch = fetch) {
  DnsCredentialInputSchema.shape.apiToken.parse(token);
  try {
    const response = await fetcher("https://api.cloudflare.com/client/v4/user/tokens/verify", {
      method: "GET", headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10_000), redirect: "error",
    });
    const body = VerifySchema.parse(JSON.parse(await readBoundedText(response)) as unknown);
    const success = response.ok && body.success && body.result?.status === "active";
    return DnsCredentialTestResultSchema.parse({ success, message: success ? "Cloudflare token is active" : "Cloudflare did not verify an active token" });
  } catch {
    return DnsCredentialTestResultSchema.parse({ success: false, message: "Cloudflare token verification failed or timed out" });
  }
}
export function createDnsCredentials(db: DatabaseConnection, secrets: SecretBox, now: () => Date) {
  const row = (id: number) => {
    IdSchema.parse(id);
    const value = db.query("SELECT * FROM dns_credentials WHERE id = ?", [id])[0];
    if (!value) throw new CertificateError("not_found", "DNS credential not found");
    return RowSchema.parse(value);
  };
  const metadata = (value: z.infer<typeof RowSchema>) => DnsCredentialSchema.parse({ id: value.id, name: value.name,
    provider: value.provider, ownerUserId: value.owner_user_id, createdAt: value.created_at, updatedAt: value.updated_at });
  return {
    get(id: number, principal: Principal) { authorize(principal); return metadata(row(id)); },
    list(query: unknown, principal: Principal) {
      authorize(principal);
      const { page, perPage } = PageQuerySchema.parse(query);
      const items = db.query("SELECT * FROM dns_credentials ORDER BY id LIMIT ? OFFSET ?", [perPage, (page - 1) * perPage]).map((value) => metadata(RowSchema.parse(value)));
      const total = z.object({ total: z.number().int().nonnegative() }).parse(db.query("SELECT COUNT(*) AS total FROM dns_credentials")[0]).total;
      return DnsCredentialPageSchema.parse({ items, page, perPage, total });
    },
    create(input: unknown, principal: Principal) {
      const actor = authorize(principal, true);
      const value = DnsCredentialInputSchema.parse(input);
      const time = now().toISOString();
      const sealed = secrets.seal(value.apiToken, "dns-credential");
      const id = IdSchema.parse(db.query("INSERT INTO dns_credentials (name, provider, secret_enc, owner_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
        [value.name, value.provider, sealed, ownerId(actor), time, time])[0]?.id);
      return metadata(row(id));
    },
    update(id: number, input: unknown, principal: Principal) {
      authorize(principal, true, row(id).owner_user_id);
      const value = DnsCredentialInputSchema.parse(input);
      db.execute("UPDATE dns_credentials SET name = ?, provider = ?, secret_enc = ?, updated_at = ? WHERE id = ?",
        [value.name, value.provider, secrets.seal(value.apiToken, "dns-credential"), now().toISOString(), id]);
      return metadata(row(id));
    },
    remove(id: number, principal: Principal) {
      authorize(principal, true, row(id).owner_user_id);
      if (db.query("SELECT id FROM certificates WHERE dns_credential_id = ? LIMIT 1", [id]).length) {
        throw new CertificateError("conflict", "DNS credential is used by a certificate");
      }
      db.execute("DELETE FROM dns_credentials WHERE id = ?", [id]);
    },
    token(id: number) { return DnsCredentialInputSchema.shape.apiToken.parse(secrets.open(row(id).secret_enc, "dns-credential")); },
    async test(id: number, principal: Principal) {
      authorize(principal, true, row(id).owner_user_id);
      return testCloudflareToken(this.token(id));
    },
  };
}
