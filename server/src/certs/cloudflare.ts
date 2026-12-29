import { z, DnsCredentialInputSchema, Hostname } from "@npc/shared";
import { readBoundedText } from "./bounded-body";
import { redactOutput } from "./redact";

const Id = z.string().length(32).regex(/^[a-f0-9]{32}$/);
export const ChallengeSchema = z.strictObject({
  fqdn: z.string().max(270).toLowerCase().regex(/^_acme-challenge\..+\.$/)
    .refine((name) => Hostname.safeParse(name.slice(16, -1)).success),
  value: z.string().length(43).regex(/^[A-Za-z0-9_-]{43}$/),
});
const Envelope = z.object({
  success: z.boolean(), errors: z.array(z.object({ code: z.number().int(), message: z.string() })).max(100),
  result: z.unknown().optional(),
});
const Zone = z.strictObject({ id: Id, name: Hostname });
const RecordId = z.strictObject({ id: Id });
const ApiObject = z.record(z.string(), z.unknown());

export class CloudflareError extends Error {}
export interface CloudflareClient {
  present(fqdn: string, value: string): Promise<{ zoneId: string; recordId: string }>;
  remove(zoneId: string, recordId: string): Promise<void>;
}

export function createCloudflareClient(token: string, fetcher: typeof fetch = fetch): CloudflareClient {
  DnsCredentialInputSchema.shape.apiToken.parse(token);
  const zones = new Map<string, string | null>();
  const call = async (path: string, method: string, payload?: unknown): Promise<unknown> => {
    try {
      const response = await fetcher(`https://api.cloudflare.com/client/v4${path}`, {
        method, headers: { Authorization: `Bearer ${token}`, ...(payload === undefined ? {} : { "Content-Type": "application/json" }) },
        ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
        signal: AbortSignal.timeout(10_000), redirect: "error",
      });
      const text = await readBoundedText(response);
      let parsed: unknown;
      try { parsed = JSON.parse(text) as unknown; }
      catch { throw new CloudflareError(`Cloudflare: API request failed (HTTP ${response.status})`); }
      const body = Envelope.parse(parsed);
      if (!response.ok || !body.success) {
        const detail = body.errors.map((error) => `${error.code} ${error.message}`).join("; ");
        const safe = redactOutput(detail.replace(/[\p{Cc}\p{Cf}]/gu, ""), token).trim().slice(0, 200);
        throw new CloudflareError(`Cloudflare: ${safe || `API request failed (HTTP ${response.status})`}`);
      }
      return body.result;
    } catch (error) {
      if (error instanceof CloudflareError) throw error;
      throw new CloudflareError("Cloudflare: API request failed or timed out");
    }
  };
  const zoneFor = async (fqdn: string) => {
    const labels = fqdn.slice(16, -1).split(".");
    for (let index = 0; index < labels.length - 1; index++) {
      const candidate = labels.slice(index).join(".");
      const cached = zones.get(candidate);
      if (cached) return cached;
      if (cached === null) continue;
      const result = z.array(ApiObject).max(100).parse(await call(`/zones?name=${encodeURIComponent(candidate)}&status=active`, "GET"));
      const found = result.map((zone) => Zone.parse({ id: zone.id, name: zone.name })).find((zone) => zone.name === candidate);
      if (found) { zones.set(candidate, found.id); return found.id; }
      zones.set(candidate, null);
    }
    throw new CloudflareError(redactOutput(`Cloudflare: no zone for ${fqdn.slice(0, -1)} visible to this token`, token));
  };
  return {
    async present(fqdn, value) {
      const challenge = ChallengeSchema.parse({ fqdn, value });
      try {
        const zoneId = await zoneFor(challenge.fqdn);
        const raw = ApiObject.parse(await call(`/zones/${zoneId}/dns_records`, "POST", {
          type: "TXT", name: challenge.fqdn.slice(0, -1), content: `"${challenge.value}"`, ttl: 120,
        }));
        return { zoneId, recordId: RecordId.parse({ id: raw.id }).id };
      } catch (error) {
        if (error instanceof CloudflareError) throw error;
        throw new CloudflareError("Cloudflare: invalid API response");
      }
    },
    async remove(zoneId, recordId) {
      Id.parse(zoneId); Id.parse(recordId);
      try {
        const raw = ApiObject.parse(await call(`/zones/${zoneId}/dns_records/${recordId}`, "DELETE"));
        if (RecordId.parse({ id: raw.id }).id !== recordId) throw new Error("Record mismatch");
      } catch (error) {
        if (error instanceof CloudflareError) throw error;
        throw new CloudflareError("Cloudflare: invalid API response");
      }
    },
  };
}
