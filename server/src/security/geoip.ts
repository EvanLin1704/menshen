import { join } from "node:path";
import { GeoipStatusSchema, z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import { readSecuritySettings } from "../settings";
import type { Fetch } from "./common";
import { atomicFile, download, readBounded } from "./download";

const marker = Buffer.from("abcdef4d61784d696e642e636f6d", "hex");
const limit = 20 * 1024 * 1024;
export function validateMmdb(bytes: Buffer): void {
  const offset = bytes.lastIndexOf(marker);
  if (offset < 16 || bytes.length - offset > 128 * 1024) throw new Error("MMDB metadata marker missing");
  const start = offset + marker.length;
  let reads = 0;
  const decode = (position: number, depth = 0): [unknown, number] => {
    if (depth > 16 || ++reads > 10000) throw new Error("Invalid MMDB metadata nesting");
    let cursor = position;
    const take = (size: number) => {
      if (cursor < start || cursor + size > bytes.length) throw new Error("Truncated MMDB metadata");
      const result = bytes.subarray(cursor, cursor + size); cursor += size; return result;
    };
    const control = take(1)[0] ?? 0;
    let type = control >> 5;
    if (type === 1) {
      const size = ((control >> 3) & 3) + 1;
      const packed = take(size).reduce((value, byte) => value * 256 + byte, size === 4 ? 0 : control & 7);
      const pointer = packed + (size === 2 ? 2048 : size === 3 ? 526336 : 0);
      return [decode(start + pointer, depth + 1)[0], cursor];
    }
    if (type === 0) type = (take(1)[0] ?? 0) + 7;
    let size = control & 31;
    if (size >= 29) {
      const extra = size - 28;
      size = (size === 29 ? 29 : size === 30 ? 285 : 65821) + take(extra).reduce((value, byte) => value * 256 + byte, 0);
    }
    if (size > 131072) throw new Error("Invalid MMDB metadata size");
    if (type === 7 || type === 11) {
      if (size > 1000) throw new Error("Invalid MMDB metadata container");
      const entries: [string, unknown][] = [];
      const array: unknown[] = [];
      for (let index = 0; index < size; index++) {
        let key: unknown;
        if (type === 7) { [key, cursor] = decode(cursor, depth + 1); if (typeof key !== "string") throw new Error("Invalid MMDB key"); }
        const [value, end] = decode(cursor, depth + 1); cursor = end;
        if (type === 7) entries.push([String(key), value]); else array.push(value);
      }
      return [type === 7 ? Object.fromEntries(entries) : array, cursor];
    }
    if (type === 14) { if (size > 1) throw new Error("Invalid MMDB boolean"); return [size === 1, cursor]; }
    const data = take(size);
    if (type === 2) return [new TextDecoder("utf-8", { fatal: true }).decode(data), cursor];
    if ([5, 6, 9, 10].includes(type)) {
      const value = data.reduce((value, byte) => value * 256 + byte, 0);
      if (!Number.isSafeInteger(value)) throw new Error("Invalid MMDB integer");
      return [value, cursor];
    }
    if (type === 4) return [data, cursor];
    throw new Error("Unsupported MMDB metadata type");
  };
  const [raw, end] = decode(start);
  const parsed = z.object({ database_type: z.literal("DBIP-Country-Lite"), node_count: z.number().int().positive(),
    record_size: z.union([z.literal(24), z.literal(28), z.literal(32)]), ip_version: z.union([z.literal(4), z.literal(6)]),
    binary_format_major_version: z.literal(2), binary_format_minor_version: z.number().int().nonnegative(),
    build_epoch: z.number().int().positive() }).safeParse(raw);
  if (!parsed.success) throw new Error("Invalid MMDB metadata");
  const metadata = parsed.data;
  const treeEnd = metadata.node_count * metadata.record_size / 4;
  if (end !== bytes.length || treeEnd + 16 > offset || !bytes.subarray(treeEnd, treeEnd + 16).equals(Buffer.alloc(16))) throw new Error("Invalid MMDB search tree");
}
export function createGeoip(deps: { files: FileSystem; db: DatabaseConnection; dataDir: string; fetch: Fetch; now: () => Date; signal: AbortSignal }) {
  const path = join(deps.dataDir, "geoip/dbip-country-lite.mmdb");
  const status = () => {
    let available = false;
    try { if (deps.files.exists(path, "file") && deps.files.fileSize(path) <= limit) { validateMmdb(deps.files.readFile(path)); available = true; } } catch { }
    return GeoipStatusSchema.parse({ ...readSecuritySettings(deps.db).geoip, available });
  };
  return { status, async update(beforeActivate: () => Promise<void> = () => Promise.resolve()) {
    const signal = AbortSignal.any([deps.signal, AbortSignal.timeout(60000)]);
    let compressed: Buffer | null = null;
    let edition = "";
    for (let month = 0; month < 2; month++) {
      const time = deps.now();
      edition = new Date(Date.UTC(time.getUTCFullYear(), time.getUTCMonth() - month, 1)).toISOString().slice(0, 7);
      compressed = await download(deps.fetch, `https://download.db-ip.com/free/dbip-country-lite-${edition}.mmdb.gz`, limit, signal);
      if (compressed !== null) break;
    }
    if (!compressed) throw new Error("Current and previous GeoIP editions unavailable");
    const stream = new Response(new Uint8Array(compressed)).body;
    if (!stream) throw new Error("GeoIP body missing");
    const bytes = await readBounded(stream.pipeThrough(new DecompressionStream("gzip")), limit, signal);
    validateMmdb(bytes);
    await beforeActivate();
    signal.throwIfAborted();
    const metadata = { ...readSecuritySettings(deps.db).geoip, edition, updatedAt: deps.now().toISOString() };
    const before = deps.files.exists(path) ? deps.files.readFile(path) : null;
    atomicFile(deps.files, path, bytes);
    try { deps.db.execute("UPDATE settings SET value = ?, updated_at = ? WHERE key = 'security.geoip'", [JSON.stringify(metadata), metadata.updatedAt]); }
    catch (error) { if (before) atomicFile(deps.files, path, before); else deps.files.remove(path); throw error; }
    return status();
  } };
}
