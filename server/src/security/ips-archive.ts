import { createHash } from "node:crypto";
import { z } from "@npc/shared";
import { readBounded } from "./download";

export const IPS_ARCHIVE_NAME = "emerging-all.rules.tar.gz";
export const IPS_ARCHIVE_LIMIT = 16 * 1024 * 1024;
export const IPS_EXPANDED_LIMIT = 128 * 1024 * 1024;
export const IPS_CHECKSUM_LIMIT = 1024;
export const IpsArchiveDigest = z.string().length(32).regex(/^[a-f0-9]+(?![\s\S])/);
const checksumHex = z.string().length(32).regex(/^[a-fA-F0-9]+(?![\s\S])/);
const checksumFields = z.union([z.tuple([checksumHex]), z.tuple([checksumHex, z.literal(IPS_ARCHIVE_NAME)])]);
const block = 512;
const rulesName = Buffer.alloc(100);
rulesName.write("emerging-all.rules");

export class IpsArchiveError extends Error {}

export function verifyIpsArchiveDigest(archive: Uint8Array, checksum: Uint8Array): string {
  if (!archive.length || archive.length > IPS_ARCHIVE_LIMIT) throw new IpsArchiveError("IPS archive exceeds compressed size limit or is empty");
  if (!checksum.length || checksum.length > IPS_CHECKSUM_LIMIT) throw new IpsArchiveError("IPS archive checksum exceeds size limit or is empty");
  let expected: string;
  try {
    expected = checksumFields.parse(new TextDecoder("utf-8", { fatal: true }).decode(checksum).trim().split(/[ \t\r\n]+/))[0].toLowerCase();
  } catch { throw new IpsArchiveError("IPS archive checksum has invalid format"); }
  const digest = createHash("md5").update(archive).digest("hex");
  if (digest !== expected) throw new IpsArchiveError("IPS archive digest mismatch");
  return digest;
}

function octal(bytes: Buffer): number {
  let start = 0, end = bytes.length;
  while (start < end && bytes.at(start) === 32) start++;
  while (end > start && (bytes.at(end - 1) === 0 || bytes.at(end - 1) === 32)) end--;
  if (start === end) throw new IpsArchiveError("IPS archive has an invalid tar number");
  let value = 0;
  for (const byte of bytes.subarray(start, end)) {
    if (byte < 48 || byte > 55) throw new IpsArchiveError("IPS archive has an invalid tar number");
    value = value * 8 + byte - 48;
  }
  if (!Number.isSafeInteger(value)) throw new IpsArchiveError("IPS archive has an invalid tar number");
  return value;
}

function readTar(tar: Buffer): Buffer {
  if (tar.length < 3 * block || tar.length % block !== 0) throw new IpsArchiveError("IPS archive tar is truncated");
  const header = tar.subarray(0, block), magic = header.subarray(257, 265);
  if (!magic.equals(Buffer.from("ustar\0" + "00")) && !magic.equals(Buffer.from("ustar  \0"))) {
    throw new IpsArchiveError("IPS archive has an unsupported tar header");
  }
  const checksum = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
  if (checksum !== octal(header.subarray(148, 156))) throw new IpsArchiveError("IPS archive tar header checksum mismatch");
  if ((header[156] !== 0 && header[156] !== 48) || header.subarray(157, 257).some((byte) => byte !== 0)) {
    throw new IpsArchiveError("IPS archive must contain a regular file without links or extensions");
  }
  if (!header.subarray(0, 100).equals(rulesName) || header.subarray(345).some((byte) => byte !== 0)) {
    throw new IpsArchiveError("IPS archive entry must be emerging-all.rules without path components");
  }
  const size = octal(header.subarray(124, 136));
  if (size > IPS_EXPANDED_LIMIT) throw new IpsArchiveError("IPS archive entry exceeds size limit");
  const end = block + size, paddedEnd = block + Math.ceil(size / block) * block;
  if (paddedEnd + 2 * block > tar.length) throw new IpsArchiveError("IPS archive tar entry or terminator is truncated");
  if (tar.subarray(end, paddedEnd).some((byte) => byte !== 0)) throw new IpsArchiveError("IPS archive tar entry has invalid padding");
  if (tar.subarray(paddedEnd).some((byte) => byte !== 0)) throw new IpsArchiveError("IPS archive must contain exactly one entry and zero trailing blocks");
  return tar.subarray(block, end);
}

export async function extractIpsRules(archive: Uint8Array, signal: AbortSignal): Promise<Buffer> {
  if (!archive.length || archive.length > IPS_ARCHIVE_LIMIT) throw new IpsArchiveError("IPS archive exceeds compressed size limit or is empty");
  let tar: Buffer;
  try {
    const body = new Response(new Uint8Array(archive)).body;
    if (!body) throw new Error("Missing body");
    tar = await readBounded(body.pipeThrough(new DecompressionStream("gzip")), IPS_EXPANDED_LIMIT, signal);
  } catch (error) {
    signal.throwIfAborted();
    if (error instanceof Error && error.message === "Download exceeds size limit") throw new IpsArchiveError("IPS archive exceeds expanded size limit");
    throw new IpsArchiveError("IPS archive gzip is invalid or truncated");
  }
  signal.throwIfAborted();
  return readTar(tar);
}
