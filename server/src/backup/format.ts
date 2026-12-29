import { createCipheriv, createDecipheriv, createHash, randomBytes, scrypt } from "node:crypto";
import { BACKUP_MAX_BYTES, BackupManifestSchema, BackupPassphraseSchema } from "@npc/shared";
import type { BackupManifest } from "@npc/shared";

export const INVALID_BACKUP = "Backup file is invalid or the passphrase is wrong";
export const HEADER_BYTES = 50;
export const MANIFEST_MAX_BYTES = 8 * 1024 * 1024;
const TAG_BYTES = 16, N = 131072, R = 8, P = 1;
export const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const keyFor = (passphrase: string, salt: Uint8Array): Promise<Buffer> => new Promise((resolve, reject) => {
  scrypt(BackupPassphraseSchema.parse(passphrase), salt, 32, { N, r: R, p: P, maxmem: 256 * 1024 * 1024 },
    (error, key) => { if (error) reject(error); else resolve(key); });
});
function length(value: number): Buffer { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(value); return bytes; }
export function validateFiles(manifest: BackupManifest, files: ReadonlyMap<string, Uint8Array>): void {
  if (files.size !== manifest.files.length) throw new Error(INVALID_BACKUP);
  const names = new Set(manifest.files.map((file) => file.name));
  for (const file of manifest.files) {
    const bytes = files.get(file.name);
    if (!bytes || bytes.byteLength !== file.bytes || digest(bytes) !== file.sha256) throw new Error(INVALID_BACKUP);
    const parts = file.name.split("/");
    for (let i = 1; i < parts.length; i++) if (names.has(parts.slice(0, i).join("/"))) throw new Error(INVALID_BACKUP);
  }
}

export async function encode(value: BackupManifest, files: ReadonlyMap<string, Uint8Array>, passphrase: string): Promise<Buffer> {
  let key: Buffer | undefined, plain: Buffer | undefined;
  try {
    const manifest = BackupManifestSchema.parse(value), json = Buffer.from(JSON.stringify(manifest));
    const size = HEADER_BYTES + TAG_BYTES + 4 + json.length + manifest.files.reduce((sum, file) => sum + 4 + file.bytes, 0);
    if (json.length > MANIFEST_MAX_BYTES || size > BACKUP_MAX_BYTES) throw new Error(INVALID_BACKUP);
    validateFiles(manifest, files);
    const header = Buffer.alloc(HEADER_BYTES);
    header.write("NPCBACKUP", 0, "ascii"); header.writeUInt8(1, 9);
    header.writeUInt32BE(N, 10); header.writeUInt32BE(R, 14); header.writeUInt32BE(P, 18);
    randomBytes(16).copy(header, 22); randomBytes(12).copy(header, 38);
    plain = Buffer.concat([length(json.length), json, ...manifest.files.flatMap((file) => [length(file.bytes), files.get(file.name)!])]);
    key = await keyFor(passphrase, header.subarray(22, 38));
    const cipher = createCipheriv("aes-256-gcm", key, header.subarray(38)); cipher.setAAD(header);
    return Buffer.concat([header, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  } catch { throw new Error(INVALID_BACKUP); }
  finally { key?.fill(0); plain?.fill(0); }
}

export async function decode(bytes: Uint8Array, passphrase: string): Promise<{ manifest: BackupManifest; files: Map<string, Buffer> }> {
  let key: Buffer | undefined, plain: Buffer | undefined;
  try {
    if (bytes.byteLength > BACKUP_MAX_BYTES || bytes.byteLength < HEADER_BYTES + TAG_BYTES + 4) throw new Error(INVALID_BACKUP);
    const archive = Buffer.from(bytes), header = archive.subarray(0, HEADER_BYTES);
    if (header.toString("ascii", 0, 9) !== "NPCBACKUP" || header.readUInt8(9) !== 1 ||
      header.readUInt32BE(10) !== N || header.readUInt32BE(14) !== R || header.readUInt32BE(18) !== P) throw new Error(INVALID_BACKUP);
    key = await keyFor(passphrase, header.subarray(22, 38));
    const cipher = createDecipheriv("aes-256-gcm", key, header.subarray(38)); cipher.setAAD(header);
    cipher.setAuthTag(archive.subarray(-TAG_BYTES));
    plain = Buffer.concat([cipher.update(archive.subarray(HEADER_BYTES, -TAG_BYTES)), cipher.final()]);
    const jsonLength = plain.readUInt32BE(0);
    if (jsonLength > MANIFEST_MAX_BYTES || jsonLength > plain.length - 4) throw new Error(INVALID_BACKUP);
    const manifest = BackupManifestSchema.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain.subarray(4, 4 + jsonLength))) as unknown);
    let offset = 4 + jsonLength;
    const files = new Map<string, Buffer>();
    for (const file of manifest.files) {
      if (plain.readUInt32BE(offset) !== file.bytes) throw new Error(INVALID_BACKUP);
      offset += 4;
      if (file.bytes > plain.length - offset) throw new Error(INVALID_BACKUP);
      files.set(file.name, Buffer.from(plain.subarray(offset, offset + file.bytes))); offset += file.bytes;
    }
    if (offset !== plain.length) throw new Error(INVALID_BACKUP);
    validateFiles(manifest, files);
    return { manifest, files };
  } catch { throw new Error(INVALID_BACKUP); }
  finally { key?.fill(0); plain?.fill(0); }
}
