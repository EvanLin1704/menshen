import { gunzipSync } from "node:zlib";
import { z } from "@npc/shared";
import { alpinePackages } from "../alpine";
import { ApkVersionSchema } from "../apk-version";
import { text } from "./common";
import type { Extraction } from "./common";

export const compressedLimit = 4 * 1024 * 1024;
export const expandedLimit = 16 * 1024 * 1024;
const block = 512;
const Record = z.object({ name: z.string().min(1).max(200).regex(/^[a-zA-Z0-9][a-zA-Z0-9+_.-]*$/), version: ApkVersionSchema });
function octal(bytes: Buffer): number {
  const value = text(bytes);
  if (!/^ *[0-7]{1,12}[ \0]*$/.test(value)) throw new Error("Invalid tar number");
  return Number.parseInt(value.trim(), 8);
}
function field(bytes: Buffer): string {
  const end = bytes.indexOf(0);
  if (end !== -1 && bytes.subarray(end).some((byte) => byte !== 0)) throw new Error("Invalid tar field");
  return text(end === -1 ? bytes : bytes.subarray(0, end));
}
export function archive(bytes: Uint8Array): Buffer {
  if (!bytes.length || bytes.length > compressedLimit) throw new Error("APKINDEX compressed size limit");
  const tar = gunzipSync(bytes, { maxOutputLength: expandedLimit });
  if (tar.length % block) throw new Error("Truncated tar block");
  let offset = 0, pax = 0, index: Buffer | undefined;
  const names = new Set<string>();
  for (let count = 0; offset < tar.length && count < 8; count++) {
    const header = tar.subarray(offset, offset + block);
    if (header.every((byte) => byte === 0)) {
      if (tar.length - offset < 2 * block || tar.subarray(offset).some((byte) => byte !== 0) || !index) throw new Error("Invalid tar terminator");
      return index;
    }
    const magic = header.subarray(257, 265);
    if (!magic.equals(Buffer.from("ustar\0" + "00")) && !magic.equals(Buffer.from("ustar  \0"))) throw new Error("Unsupported tar format");
    const checksum = header.reduce((sum, byte, position) => sum + (position >= 148 && position < 156 ? 32 : byte), 0);
    if (checksum !== octal(header.subarray(148, 156))) throw new Error("Invalid tar checksum");
    const size = octal(header.subarray(124, 136));
    if (header[156] === 120 && size <= 4096 && pax++ < 4) {
      offset += block + Math.ceil(size / block) * block;
      if (offset > tar.length) throw new Error("Truncated tar entry or invalid padding");
      continue;
    }
    if (![0, 48].includes(header[156] ?? -1) || header.subarray(157, 257).some((byte) => byte !== 0)) throw new Error("Non-regular tar entry");
    const name = field(header.subarray(0, 100));
    if (names.has(name)) throw new Error("Duplicate tar entry");
    names.add(name);
    const signature = /^\.SIGN\.RSA\.[a-zA-Z0-9@_.-]{1,80}$/.test(name);
    if (name !== "APKINDEX" && name !== "DESCRIPTION" && !signature) throw new Error("Unexpected tar entry");
    if (signature && (names.size !== 1 || size > 8192) || name === "DESCRIPTION" && size > 4096) throw new Error("Invalid index metadata");
    const start = offset + block, end = start + size;
    offset = start + Math.ceil(size / block) * block;
    if (offset > tar.length || tar.subarray(end, offset).some((byte) => byte !== 0)) throw new Error("Truncated tar entry or invalid padding");
    if (name === "APKINDEX") index = tar.subarray(start, end);
  }
  throw new Error("Missing APKINDEX or tar terminator");
}
export function extract(bytes: Uint8Array, context: { url: string }): Extraction {
  const body = text(archive(bytes));
  if (!body.endsWith("\n\n")) throw new Error("Truncated APKINDEX records");
  const releases: NonNullable<Extraction["releases"]> = [], seen = new Set<string>();
  let records = 0;
  for (let offset = 0; offset < body.length;) {
    const end = body.indexOf("\n\n", offset);
    if (++records > 50000 || end <= offset || end - offset > 65536) throw new Error("APKINDEX record limit");
    const entry = body.slice(offset, end);
    offset = end + 2;
    let name: string | undefined, version: string | undefined;
    for (const line of entry.split("\n")) {
      if (!/^[a-zA-Z]:[^\x00-\x1f\x7f]*$/.test(line)) throw new Error("Invalid APKINDEX field");
      if (line.startsWith("P:")) { if (name !== undefined) throw new Error("Duplicate package field"); name = line.slice(2); }
      if (line.startsWith("V:")) { if (version !== undefined) throw new Error("Duplicate version field"); version = line.slice(2); }
    }
    const record = Record.parse({ name, version });
    if (seen.has(record.name)) throw new Error("Duplicate package");
    seen.add(record.name);
    const pkg = alpinePackages.find((item) => item.binary === record.name);
    if (pkg) releases.push({ component: pkg.component, version: record.version, publishedAt: null, url: context.url });
  }
  if (releases.length !== alpinePackages.length) throw new Error("Missing runtime packages in APKINDEX");
  return { releases };
}
