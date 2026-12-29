import { expect, test } from "bun:test";
import * as c from "./index";

const timestamp = "2026-10-30T00:00:00.000Z";
const pem = "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----\n";
const key = "-----BEGIN PRIVATE KEY-----\nVEVTVA==\n-----END PRIVATE KEY-----\n";
const ca = { provider: "custom", kind: "client_ca", name: "Client CA", certificatePem: pem };
const server = { provider: "custom", name: "Server", certificatePem: pem, privateKeyPem: key };
const acme = { provider: "acme", name: "ACME", challenge: "http-01", domainNames: ["example.test"] };

test("certificate requests discriminate provider then kind and preserve P1 uploads", () => {
  for (const input of [ca, { ...ca, chainPem: pem }, server, { ...server, kind: "server" }, acme, { ...acme, kind: "server" }]) {
    expect<unknown>(c.CertificateRequestSchema.parse(input)).toEqual(input);
  }
  for (const input of [
    { ...ca, privateKeyPem: key }, { ...ca, domainNames: [] }, { ...ca, challenge: "http-01" }, { ...ca, kind: "server" },
    { ...ca, kind: undefined }, { ...ca, certificatePem: key }, { ...ca, certificatePem: pem + key }, { ...ca, chainPem: pem + key },
    { ...ca, chainPem: "not PEM" }, { ...server, privateKeyPem: undefined }, { ...server, kind: "client_ca" },
    { ...acme, kind: "client_ca" }, { ...ca, provider: "acme" }, { ...ca, kind: "other" },
  ]) expect<unknown>(c.CertificateRequestSchema.safeParse(input).success).toBe(false);
});

test("client CA PEMs contain only bounded certificate blocks before server X509 validation", () => {
  const begin = "-----BEGIN CERTIFICATE-----\n";
  const end = "\n-----END CERTIFICATE-----\n";
  for (const value of [pem, pem.replaceAll("\n", "\r\n"), pem.repeat(20), begin + "A".repeat(65536 - begin.length - end.length) + end]) {
    expect<unknown>(c.ClientCaPemSchema.safeParse(value).success).toBe(true);
  }
  for (const value of ["", pem.repeat(21), ` ${pem}`, pem + "garbage", pem + key, pem + pem.replaceAll("CERTIFICATE", "PUBLIC KEY"),
    begin + end, begin + "é" + end, begin + "A".repeat(65537 - begin.length - end.length) + end]) {
    expect<unknown>(c.ClientCaPemSchema.safeParse(value).success).toBe(false);
  }
});

test("certificate metadata requires kind and supports client CAs without DNS SANs", () => {
  const certificate = {
    id: 1, ownerUserId: 1, createdAt: timestamp, updatedAt: timestamp, name: "CA", provider: "custom", kind: "client_ca",
    challenge: null, dnsCredentialId: null, domainNames: [], keyType: "ec256", status: "issued", notBefore: timestamp, notAfter: timestamp,
    issuer: "CA", serial: "01", fingerprintSha256: "a".repeat(64), lastError: null, lastAttemptAt: null, nextRenewalCheckAt: null, renewedAt: null,
  };
  expect<unknown>(c.CertificateSchema.parse(certificate)).toEqual(certificate);
  expect<unknown>(c.CertificateSchema.parse({ ...certificate, keyType: null }).keyType).toBeNull();
  for (const keyType of ["ec256", "ec384", "rsa2048", "rsa4096"]) {
    expect<unknown>(c.CertificateSchema.parse({ ...certificate, keyType }).keyType).toBe(keyType);
  }
  expect<unknown>(c.CertificateSchema.parse({ ...certificate, kind: "server", domainNames: ["example.test"] }).kind).toBe("server");
  for (const patch of [{ kind: undefined }, { kind: "other" }, { provider: "other" }, { challenge: "other" }, { dnsCredentialId: 0 },
    { keyType: undefined }, { keyType: "rsa3072" }, { keyType: "ec521" }, { keyType: "" },
    { privateKeyPem: key }, { domainNames: ["a.test", "a.test"] }]) expect<unknown>(c.CertificateSchema.safeParse({ ...certificate, ...patch }).success).toBe(false);
  expect<unknown>(c.CertificateSchema.extend({ domainNames: c.DomainNames }).safeParse({ ...certificate, kind: "server", domainNames: ["example.test"] }).success).toBe(true);
});
