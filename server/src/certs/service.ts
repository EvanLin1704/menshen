import { z, CertificateSchema, CertificateRequestSchema, CertificateUpdateSchema, CertificatePageSchema, IdSchema,
  PageQuerySchema } from "@npc/shared";
import type { Certificate } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { Logger } from "../adapters/logger";
import type { CertificateMaterial, createCertificateStore } from "./store";
import { validateUpload, validateClientCaUpload } from "./store";
import type { createAcmeSettings } from "./settings";
import type { createDnsCredentials } from "./dns";
import type { createLegoRunner } from "./lego";
import { authorize, CertificateError, DAY, ownerId, systemPrincipal } from "./types";
import type { Principal, CertificateUsage } from "./types";

const select = `SELECT id, name, provider, kind, challenge, dns_credential_id AS dnsCredentialId,
  domain_names AS domainNames, key_type AS keyType, status, not_before AS notBefore, not_after AS notAfter,
  issuer, serial, fingerprint_sha256 AS fingerprintSha256, last_error AS lastError, last_attempt_at AS lastAttemptAt,
  next_renewal_check_at AS nextRenewalCheckAt, renewed_at AS renewedAt, owner_user_id AS ownerUserId,
  created_at AS createdAt, updated_at AS updatedAt FROM certificates`;
const RowSchema = CertificateSchema.extend({ domainNames: z.string().transform((value) => JSON.parse(value) as unknown).pipe(CertificateSchema.shape.domainNames) });

type CertificateRequest = z.output<typeof CertificateRequestSchema>;
type AcmeRequest = Extract<CertificateRequest, { provider: "acme" }>;

export function createCertificateService(deps: {
  db: DatabaseConnection; store: ReturnType<typeof createCertificateStore>; settings: ReturnType<typeof createAcmeSettings>;
  dns: ReturnType<typeof createDnsCredentials>; runLego: ReturnType<typeof createLegoRunner>; now: () => Date;
  dataDir: string; logger: Logger; usage?: CertificateUsage;
}) {
  const { db, store, settings, dns, now } = deps;
  let tail: Promise<unknown> = Promise.resolve();
  const serial = <T>(operation: () => Promise<T> | T): Promise<T> => {
    const result = tail.then(operation);
    tail = result.catch(() => undefined);
    return result;
  };
  const stored = (id: number): Certificate => {
    IdSchema.parse(id);
    const row = db.query(`${select} WHERE id = ?`, [id])[0];
    if (!row) throw new CertificateError("not_found", "Certificate not found");
    return RowSchema.parse(row);
  };
  const onRead = (item: Certificate): Certificate => CertificateSchema.parse({ ...item,
    status: item.status !== "revoked" && item.notAfter && Date.parse(item.notAfter) <= now().getTime() ? "expired" : item.status });
  const nextCheck = () => new Date(now().getTime() + DAY).toISOString();
  const failure = (id: number, message: string) => {
    db.execute("UPDATE certificates SET status = 'failed', last_error = ?, next_renewal_check_at = ?, updated_at = ? WHERE id = ?",
      [message.slice(0, 65536), nextCheck(), now().toISOString(), id]);
    deps.logger.error("Certificate operation failed", { certificateId: id, error: message.slice(0, 65536) });
  };
  const saveMaterial = (id: number, material: CertificateMaterial, renewedAt: string | null) => {
    const item = stored(id);
    store.install(id, material);
    db.execute(`UPDATE certificates SET domain_names = ?, key_type = ?, status = 'issued', not_before = ?, not_after = ?,
      issuer = ?, serial = ?, fingerprint_sha256 = ?, last_error = NULL, next_renewal_check_at = ?, renewed_at = ?, updated_at = ? WHERE id = ?`,
    [JSON.stringify(item.provider === "acme" ? item.domainNames : material.domainNames), material.keyType, material.notBefore, material.notAfter, material.issuer, material.serial,
      material.fingerprintSha256, item.provider === "acme" ? nextCheck() : null, renewedAt, now().toISOString(), id]);
  };
  const acmeAttempt = async (id: number, renew: boolean) => {
    const item = stored(id);
    db.execute("UPDATE certificates SET status = 'pending', last_attempt_at = ?, updated_at = ?, last_error = NULL WHERE id = ?",
      [now().toISOString(), now().toISOString(), id]);
    try {
      const config = settings.read();
      if (!config.email || !config.tosAcceptedAt) throw new CertificateError("validation", "Configure ACME email and accept the terms of service first");
      const request = CertificateRequestSchema.parse({ provider: "acme", challenge: item.challenge, domainNames: item.domainNames,
        keyType: item.keyType, name: item.name, ...(item.dnsCredentialId ? { dnsCredentialId: item.dnsCredentialId } : {}) });
      if (request.provider !== "acme") throw new Error("Invalid stored provider");
      const credentialId = item.dnsCredentialId;
      await deps.runLego({ settings: { ...config, email: config.email }, certificate: request, dataDir: deps.dataDir }, {
        renew, force: !!item.notAfter && Date.parse(item.notAfter) - now().getTime() <= 30 * DAY,
        ...(credentialId ? { token: () => dns.token(credentialId) } : {}),
      });
      const first = item.domainNames[0];
      if (!first) throw new Error("Missing domain");
      const material = store.fromLego(first, now());
      if (material.domainNames.length !== item.domainNames.length || item.domainNames.some((name) => !material.domainNames.includes(name))) {
        throw new CertificateError("validation", "Issued SANs do not match the requested domains");
      }
      if (material.keyType !== item.keyType) throw new CertificateError("validation", "Issued key type does not match the request");
      const changed = item.fingerprintSha256 !== material.fingerprintSha256;
      saveMaterial(id, material, renew && changed ? now().toISOString() : item.renewedAt);
    } catch (error) {
      failure(id, error instanceof Error ? error.message : "Certificate operation failed");
    }
    return onRead(stored(id));
  };
  const checkAcme = (request: AcmeRequest, actor: Principal) => {
    const config = settings.read();
    if (!config.email || !config.tosAcceptedAt) throw new CertificateError("validation", "Configure ACME email and accept the terms of service first");
    if (request.challenge === "http-01" && request.domainNames.some((domain) => domain.startsWith("*."))) {
      throw new CertificateError("validation", "Wildcard certificates require DNS-01");
    }
    if (request.dnsCredentialId) {
      const credential = dns.get(request.dnsCredentialId, actor);
      authorize(actor, true, credential.ownerUserId);
    }
    if (db.query("SELECT id FROM certificates WHERE provider = 'acme' AND json_extract(domain_names, '$[0]') = ?", [request.domainNames[0] ?? ""]).length) {
      throw new CertificateError("conflict", "An ACME certificate already uses this first domain");
    }
  };
  const insert = (request: CertificateRequest, owner: number, material?: CertificateMaterial): number => {
    const time = now().toISOString();
    return IdSchema.parse(db.query(`INSERT INTO certificates
      (name, provider, kind, challenge, dns_credential_id, domain_names, key_type, status, owner_user_id, created_at, updated_at, last_attempt_at, next_renewal_check_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?) RETURNING id`,
    [request.name, request.provider, request.kind ?? "server", request.provider === "acme" ? request.challenge : null,
      request.provider === "acme" ? request.dnsCredentialId ?? null : null,
      JSON.stringify(request.provider === "acme" ? request.domainNames : material?.domainNames),
      request.provider === "acme" ? request.keyType ?? settings.read().keyType : material?.keyType ?? null, owner, time, time, time,
      request.provider === "acme" ? time : null])[0]?.id);
  };
  const service = {
    get(id: number, principal: Principal) { authorize(principal); return onRead(stored(id)); },
    list(query: unknown, principal: Principal) {
      authorize(principal);
      const { page, perPage } = PageQuerySchema.parse(query);
      const items = db.query(`${select} ORDER BY id LIMIT ? OFFSET ?`, [perPage, (page - 1) * perPage]).map((row) => onRead(RowSchema.parse(row)));
      const total = z.object({ total: z.number().int().nonnegative() }).parse(db.query("SELECT COUNT(*) AS total FROM certificates")[0]).total;
      return CertificatePageSchema.parse({ items, page, perPage, total });
    },
    insertPending(input: unknown, principal: Principal): Certificate {
      const actor = authorize(principal, true), owner = ownerId(actor), request = CertificateRequestSchema.parse(input);
      if (request.provider !== "acme") throw new CertificateError("validation", "Only ACME certificates can be requested");
      checkAcme(request, actor);
      return stored(insert(request, owner));
    },
    request(input: unknown, principal: Principal) {
      const actor = authorize(principal, true);
      const owner = ownerId(actor);
      const request = CertificateRequestSchema.parse(input);
      return serial(async () => {
        const material = request.provider === "custom"
          ? request.kind === "client_ca" ? validateClientCaUpload(request, now()) : validateUpload(requestToUpload(request), now())
          : undefined;
        if (request.provider === "acme") checkAcme(request, actor);
        const id = insert(request, owner, material);
        if (!material) return acmeAttempt(id, false);
        try { saveMaterial(id, material, null); }
        catch (error) { failure(id, "Unable to install custom certificate"); throw error; }
        return onRead(stored(id));
      });
    },
    renew(id: number, principal: Principal = systemPrincipal) {
      authorize(principal, true);
      return serial(() => {
        const item = stored(id);
        authorize(principal, true, item.ownerUserId);
        if (item.provider !== "acme") throw new CertificateError("validation", "Custom certificates cannot be renewed through ACME");
        return acmeAttempt(id, !!item.notAfter);
      });
    },
    update(id: number, input: unknown, principal: Principal) {
      const value = CertificateUpdateSchema.parse(input);
      return serial(() => {
        authorize(principal, true, stored(id).ownerUserId);
        db.execute("UPDATE certificates SET name = ?, updated_at = ? WHERE id = ?", [value.name, now().toISOString(), id]);
        return onRead(stored(id));
      });
    },
    remove(id: number, principal: Principal) {
      return serial(() => {
        const item = stored(id);
        authorize(principal, true, item.ownerUserId);
        if (deps.usage?.isInUse(id)) throw new CertificateError("conflict", "Certificate is in use by a host");
        store.remove(id, item.provider === "acme" ? item.domainNames[0] : undefined);
        db.execute("DELETE FROM certificates WHERE id = ?", [id]);
      });
    },
    download(id: number, principal: Principal) { authorize(principal); stored(id); return store.download(id); },
    due() {
      return db.query("SELECT id FROM certificates WHERE provider = 'acme' AND status != 'revoked' AND (next_renewal_check_at IS NULL OR next_renewal_check_at <= ?) ORDER BY id", [now().toISOString()])
        .map((row) => IdSchema.parse(row.id));
    },
    reloadFailed(id: number) { failure(id, "Certificate installed but nginx reload failed"); return onRead(stored(id)); },
    lookup: {
      exists(id: number) { IdSchema.parse(id); return db.query("SELECT id FROM certificates WHERE id = ?", [id]).length > 0; },
      pathsFor(id: number) {
        if (!service.lookup.exists(id)) return undefined;
        const item = stored(id);
        return item.fingerprintSha256 ? { fullchain: store.pathsFor(id).fullchain, key: store.pathsFor(id).key } : undefined;
      },
    },
  };
  return service;
}
function requestToUpload(request: Extract<CertificateRequest, { provider: "custom"; privateKeyPem: string }>) {
  return { certificatePem: request.certificatePem, privateKeyPem: request.privateKeyPem,
    ...(request.chainPem === undefined ? {} : { chainPem: request.chainPem }) };
}
