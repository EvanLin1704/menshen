import { gzipSync } from "node:zlib";

export function tarChecksum(header: Buffer): Buffer {
  header.fill(32, 148, 156);
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return header;
}
export function tarEntry(body: Uint8Array, options: { name?: string; type?: string; prefix?: string; link?: string;
  format?: "ustar" | "gnu"; size?: number } = {}): Buffer {
  const header = Buffer.alloc(512);
  header.write(options.name ?? "emerging-all.rules", 0, 100);
  header.write("0000600\0", 100); header.write("0000000\0", 108); header.write("0000000\0", 116);
  header.write((options.size ?? body.length).toString(8).padStart(11, "0") + "\0", 124);
  header.write("00000000000\0", 136);
  header.write(options.type ?? "0", 156, 1);
  header.write(options.link ?? "", 157, 100);
  header.write(options.format === "gnu" ? "ustar  \0" : "ustar\0" + "00", 257);
  header.write(options.prefix ?? "", 345, 155);
  return Buffer.concat([tarChecksum(header), body, Buffer.alloc((512 - body.length % 512) % 512)]);
}
export const tarArchive = (...entries: Uint8Array[]) => Buffer.concat([...entries, Buffer.alloc(1024)]);
export const rulesArchive = (rules: string) => gzipSync(tarArchive(tarEntry(Buffer.from(rules))));
