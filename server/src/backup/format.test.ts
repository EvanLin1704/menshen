import { rejects } from "node:assert/strict";
import { describe, expect, test } from "bun:test";
import { createCipheriv, scryptSync } from "node:crypto";
import { BACKUP_MAX_BYTES, BackupCreateRequestSchema, BackupManifestSchema, BackupRestoreFieldsSchema, BackupRestoreResponseSchema } from "@npc/shared";
import type { BackupManifest } from "@npc/shared";
import { decode, digest, encode, HEADER_BYTES, INVALID_BACKUP } from "./format";

const passphrase = "a sufficiently long passphrase";
const content = Buffer.from("private data\0\xff"), files = new Map([["certs/1/key.pem", content]]);
const manifest: BackupManifest = { formatVersion: 1, appVersion: "0.1.1", createdAt: "2026-11-02T12:34:00.000Z", hostname: "npc-test",
  migrations: ["0001_init.sql"], files: [{ name: "certs/1/key.pem", bytes: content.length, sha256: digest(content) }], allowlists: [] };

const forgedKey = scryptSync(passphrase, Buffer.alloc(16), 32, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
function forged(value: unknown, entry = content, suffix = Buffer.alloc(0)) {
  const header = Buffer.alloc(HEADER_BYTES); header.write("NPCBACKUP"); header[9] = 1;
  header.writeUInt32BE(131072, 10); header.writeUInt32BE(8, 14); header.writeUInt32BE(1, 18);
  const cipher = createCipheriv("aes-256-gcm", forgedKey, header.subarray(38)); cipher.setAAD(header);
  const json = Buffer.from(JSON.stringify(value)), size = Buffer.alloc(4), entrySize = Buffer.alloc(4);
  size.writeUInt32BE(json.length); entrySize.writeUInt32BE(entry.length);
  return Buffer.concat([header, cipher.update(Buffer.concat([size, json, entrySize, entry, suffix])), cipher.final(), cipher.getAuthTag()]);
}
describe("encrypted backup v1", () => {
  test("round trip, randomized salt/nonce, authenticated contents", async () => {
    const first = await encode(manifest, files, passphrase), second = await encode(manifest, files, passphrase);
    expect(first).not.toEqual(second); expect(first.includes(content)).toBe(false);
    const decoded = await decode(first, passphrase);
    expect(decoded.manifest).toEqual(manifest); expect(decoded.files).toEqual(files);
    expect(first.subarray(0, 9).toString()).toBe("NPCBACKUP");
  });
  test("every corruption and password failure has one fixed error", async () => {
    const bytes = await encode(manifest, files, passphrase);
    await rejects(decode(bytes, "wrong passphrase"), { message: INVALID_BACKUP });
    for (const offset of [0, 9, 10, 14, 18, 22, 38, HEADER_BYTES + 5, bytes.length - 1]) {
      const flipped = Buffer.from(bytes); flipped.writeUInt8(flipped.readUInt8(offset) ^ 1, offset);
      await rejects(decode(flipped, passphrase), { message: INVALID_BACKUP });
    }
    for (const truncated of [Buffer.alloc(0), bytes.subarray(0, 50), bytes.subarray(0, -1), Buffer.alloc(BACKUP_MAX_BYTES + 1)]) {
      await rejects(decode(truncated, passphrase), { message: INVALID_BACKUP });
    }
    await rejects(encode(manifest, files, "short"), { message: INVALID_BACKUP });
  }, 30_000);
  test("rejects authenticated invalid names, duplicates, hashes, lengths and extra bytes", async () => {
    for (const name of ["../a", "a/../b", "/a", "a//b", "a/./b", "a/", "A", "a\\b", "a\n", "a".repeat(202)]) {
      const bad = { ...manifest, files: [{ ...manifest.files[0]!, name }] };
      await rejects(encode(bad, new Map([[name, content]]), passphrase), { message: INVALID_BACKUP });
      await rejects(decode(forged(bad), passphrase), { message: INVALID_BACKUP });
    }
    for (const bad of [
      { ...manifest, files: [...manifest.files, ...manifest.files] },
      { ...manifest, files: [{ ...manifest.files[0], sha256: "0".repeat(64) }] },
      { ...manifest, files: [{ ...manifest.files[0], bytes: content.length + 1 }] },
      { ...manifest, unexpected: true }, { ...manifest, formatVersion: 2 },
    ]) await rejects(decode(forged(bad), passphrase), { message: INVALID_BACKUP });
    await rejects(decode(forged(manifest, content, Buffer.from("extra")), passphrase), { message: INVALID_BACKUP });
    await rejects(encode({ ...manifest, files: [{ ...manifest.files[0]!, bytes: BACKUP_MAX_BYTES }] }, files, passphrase), { message: INVALID_BACKUP });
    const conflict = { ...manifest, files: [{ ...manifest.files[0]!, name: "a" }, { ...manifest.files[0]!, name: "a/b" }] };
    await rejects(encode(conflict, new Map([["a", content], ["a/b", content]]), passphrase), { message: INVALID_BACKUP });
  }, 60_000);
  test("shared boundaries are strict and bounded", () => {
    for (const schema of [BackupCreateRequestSchema, BackupRestoreFieldsSchema]) {
      expect(schema.safeParse({ currentPassword: "old", passphrase }).success).toBe(true);
      for (const bad of ["short", "x".repeat(129)]) expect(schema.safeParse({ currentPassword: "old", passphrase: bad }).success).toBe(false);
      expect(schema.safeParse({ currentPassword: "old", passphrase, extra: true }).success).toBe(false);
    }
    expect(BackupManifestSchema.safeParse({ ...manifest, migrations: ["0001_init.sql", "0001_init.sql"] }).success).toBe(false);
    expect(BackupRestoreResponseSchema.safeParse({ status: "restarting", backupCreatedAt: manifest.createdAt, appVersion: "1", extra: true }).success).toBe(false);
  });
});
