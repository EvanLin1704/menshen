import { createPrivateKey, X509Certificate } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { join } from "node:path";
import { z, ClientCaCertificateRequestSchema, CertificateSchema, CertificatePemSchema, PrivateKeyPemSchema, DomainNames, IdSchema, KeyTypeSchema } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import { CertificateError } from "./types";

function certificates(pem: string): X509Certificate[] {
  CertificatePemSchema.parse(pem);
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g);
  if (!blocks || blocks.length > 20 || blocks.reduce((rest, block) => rest.replace(block, ""), pem).trim() !== "") {
    throw new CertificateError("validation", "Expected only PEM certificates, at most 20 in chain order");
  }
  return blocks.map((block) => new X509Certificate(block));
}

export function parseCertificate(pem: string, clientCa = false) {
  try {
    const cert = certificates(pem)[0];
    if (!cert) throw new Error("Empty certificate");
    const entries = cert.subjectAltName?.split(/,\s*/) ?? [];
    if (!clientCa && entries.some((entry) => !entry.startsWith("DNS:"))) throw new Error("Only DNS subject alternative names are supported");
    const names = entries.filter((entry) => entry.startsWith("DNS:")).map((entry) => entry.slice(4));
    const domainNames = (clientCa ? CertificateSchema.shape.domainNames : DomainNames).parse(names);
    return {
      subject: z.string().max(4096).parse(cert.subject ?? ""), domainNames,
      notBefore: new Date(cert.validFrom).toISOString(), notAfter: new Date(cert.validTo).toISOString(),
      issuer: z.string().max(4096).parse(cert.issuer), serial: z.string().max(256).parse(cert.serialNumber),
      fingerprintSha256: cert.fingerprint256.replaceAll(":", "").toLowerCase(),
    };
  } catch (error) {
    if (error instanceof CertificateError) throw error;
    throw new CertificateError("validation", "Certificate must be valid X509 PEM with 1–100 unique DNS SANs");
  }
}

function publicKeyType(key: KeyObject): z.infer<typeof KeyTypeSchema> | null {
  if (key.asymmetricKeyType === "ec") {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    return curve === "prime256v1" ? "ec256" : curve === "secp384r1" ? "ec384" : null;
  } else if (key.asymmetricKeyType === "rsa") {
    const bits = key.asymmetricKeyDetails?.modulusLength;
    return bits === 2048 ? "rsa2048" : bits === 4096 ? "rsa4096" : null;
  }
  return null;
}

export function validateUpload(input: { certificatePem: string; privateKeyPem: string; chainPem?: string }, now: Date) {
  try {
    const parsed = z.strictObject({ certificatePem: CertificatePemSchema, privateKeyPem: PrivateKeyPemSchema,
      chainPem: CertificatePemSchema.optional() }).parse(input);
    const chain = [...certificates(parsed.certificatePem), ...(parsed.chainPem ? certificates(parsed.chainPem) : [])];
    if (chain.length > 20 || new Set(chain.map((cert) => cert.fingerprint256)).size !== chain.length) {
      throw new CertificateError("validation", "Certificate chain must contain at most 20 distinct certificates");
    }
    const leaf = chain[0];
    if (!leaf) throw new Error("Missing certificate");
    if (leaf.ca) throw new CertificateError("validation", "Upload a server certificate rather than a CA certificate");
    const keyText = parsed.privateKeyPem.trim();
    if (!/^-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----$/.test(keyText)) {
      throw new CertificateError("validation", "Expected exactly one unencrypted PEM private key");
    }
    const key = createPrivateKey(keyText);
    if (!leaf.checkPrivateKey(key)) throw new CertificateError("validation", "Private key does not match the certificate");
    for (let index = 0; index < chain.length; index++) {
      const cert = chain.at(index);
      if (!cert || Date.parse(cert.validFrom) > now.getTime() || Date.parse(cert.validTo) <= now.getTime()) {
        throw new CertificateError("validation", "Certificate or chain is expired or not yet valid");
      }
      const issuer = chain.at(index + 1);
      if (issuer && (!issuer.ca || !cert.checkIssued(issuer) || !cert.verify(issuer.publicKey))) {
        throw new CertificateError("validation", "Certificate chain is not in leaf-to-issuer order or has an invalid signature");
      }
    }
    const keyType = publicKeyType(key);
    if (keyType === null) throw new Error("Unsupported server key type");
    const fullchain = CertificatePemSchema.parse(chain.map((cert) => cert.toString().trim() + "\n").join(""));
    return { ...parseCertificate(leaf.toString()), keyType, fullchain,
      chain: chain.slice(1).map((cert) => cert.toString().trim() + "\n").join(""), key: keyText + "\n" };
  } catch (error) {
    if (error instanceof CertificateError) throw error;
    throw new CertificateError("validation", "Invalid certificate/private key PEM or unsupported key type");
  }
}

export function validateClientCaUpload(input: unknown, now: Date) {
  try {
    const parsed = ClientCaCertificateRequestSchema.parse(input);
    const chain = [...certificates(parsed.certificatePem), ...(parsed.chainPem ? certificates(parsed.chainPem) : [])];
    if (chain.length > 20 || new Set(chain.map((cert) => cert.fingerprint256)).size !== chain.length) {
      throw new CertificateError("validation", "CA chain must contain at most 20 distinct certificates");
    }
    for (const [index, cert] of chain.entries()) {
      if (!cert.ca) throw new CertificateError("validation", "Every certificate must be a CA certificate");
      if (Date.parse(cert.validFrom) > now.getTime() || Date.parse(cert.validTo) <= now.getTime()) {
        throw new CertificateError("validation", "CA certificate is expired or not yet valid");
      }
      const issuer = chain.at(index + 1);
      if (issuer && (!cert.checkIssued(issuer) || !cert.verify(issuer.publicKey))) {
        throw new CertificateError("validation", "CA chain is not in leaf-to-issuer order or has an invalid signature");
      }
    }
    const first = chain[0];
    if (!first) throw new Error("Empty CA chain");
    return { ...parseCertificate(first.toString(), true), keyType: publicKeyType(first.publicKey),
      fullchain: CertificatePemSchema.parse(chain.map((cert) => cert.toString().trim() + "\n").join("")), key: null, chain: "" };
  } catch (error) {
    if (error instanceof CertificateError) throw error;
    throw new CertificateError("validation", "Invalid CA certificate PEM");
  }
}
export type CertificateMaterial = ReturnType<typeof validateUpload> | ReturnType<typeof validateClientCaUpload>;

export function createCertificateStore(files: FileSystem, dataDir: string) {
  const parent = join(dataDir, "certs");
  const acme = join(dataDir, "acme");
  files.mkdir(parent); files.mkdir(join(acme, "webroot"));
  const pathsFor = (id: number) => {
    IdSchema.parse(id);
    const directory = join(parent, String(id));
    return { fullchain: join(directory, "fullchain.pem"), key: join(directory, "privkey.pem"), chain: join(directory, "chain.pem") };
  };
  return {
    pathsFor,
    install(id: number, material: CertificateMaterial) {
      const paths = pathsFor(id);
      const directory = join(parent, String(id));
      const staging = files.temporaryDirectory(join(parent, ".certificate-"));
      try {
        files.writeText(join(staging, "fullchain.pem"), material.fullchain, true);
        if (material.key === null) {
          if (!files.exists(directory)) files.rename(staging, directory);
          else {
            if (files.exists(paths.key) || files.exists(paths.chain)) throw new CertificateError("validation", "Cannot replace a server certificate with a CA");
            files.rename(join(staging, "fullchain.pem"), paths.fullchain);
          }
          return;
        }
        files.writeText(join(staging, "privkey.pem"), material.key, true);
        files.writeText(join(staging, "chain.pem"), material.chain, true);
        files.chmod(join(staging, "privkey.pem"), 0o600);
        if (!files.exists(directory, "directory")) files.rename(staging, directory);
        else {
          const previous = { fullchain: files.readText(paths.fullchain), key: files.readText(paths.key), chain: files.readText(paths.chain) };
          try {
            files.rename(join(staging, "privkey.pem"), paths.key);
            files.rename(join(staging, "chain.pem"), paths.chain);
            files.rename(join(staging, "fullchain.pem"), paths.fullchain);
          } catch (error) {
            for (const [name, path] of Object.entries(paths)) {
              const backup = join(staging, name + ".restore");
              files.writeText(backup, z.string().parse(Reflect.get(previous, name)), true);
              files.rename(backup, path);
            }
            throw error;
          }
        }
      } finally { files.remove(staging, true); }
    },
    fromLego(firstDomain: string, now: Date) {
      const domain = DomainNames.parse([firstDomain])[0];
      if (!domain) throw new CertificateError("validation", "Missing first domain");
      const prefix = join(acme, "certificates", domain.replaceAll("*", "_"));
      try {
        const material = validateUpload({ certificatePem: files.readText(prefix + ".crt").trimStart(),
          privateKeyPem: files.readText(prefix + ".key").trimStart() }, now);
        const issuer = certificates(files.readText(prefix + ".issuer.crt").trimStart()).map((cert) => cert.fingerprint256);
        const bundled = material.chain ? certificates(material.chain).map((cert) => cert.fingerprint256) : [];
        if (issuer.join() !== bundled.join()) throw new CertificateError("validation", "lego issuer and bundled chain disagree");
        return material;
      } catch (error) {
        if (error instanceof CertificateError) throw error;
        throw new CertificateError("validation", "The certificate files lego saved are not valid PEM");
      }
    },
    download(id: number) { return CertificatePemSchema.parse(files.readText(pathsFor(id).fullchain)); },
    remove(id: number, firstDomain?: string) {
      pathsFor(id);
      files.remove(join(parent, String(id)), true);
      if (firstDomain !== undefined) {
        const domain = DomainNames.parse([firstDomain])[0];
        if (!domain) throw new CertificateError("validation", "Missing first domain");
        const prefix = join(acme, "certificates", domain.replaceAll("*", "_"));
        for (const suffix of [".crt", ".key", ".issuer.crt", ".json"]) files.remove(prefix + suffix);
      }
    },
  };
}
