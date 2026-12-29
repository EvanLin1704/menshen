import { createHmac, randomBytes } from "node:crypto";
import { TotpCode, z } from "@npc/shared";
import { constantEqual } from "./common";

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const Base32 = z.string().min(2).max(128).regex(/^[A-Z2-7]+$/);
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, result = "";
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; result += alphabet.charAt((value >>> bits) & 31); }
  }
  if (bits) result += alphabet.charAt((value << (5 - bits)) & 31);
  return result;
}
export function base32Decode(secret: string): Buffer {
  Base32.parse(secret);
  let bits = 0, value = 0;
  const bytes: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >>> bits) & 255); }
  }
  const result = Buffer.from(bytes);
  if (!constantEqual(base32Encode(result), secret)) throw new Error("Noncanonical base32");
  return result;
}
export const generateSecret = (): string => base32Encode(randomBytes(20));
export function otpauthUrl(issuer: string, account: string, secret: string): string {
  z.string().min(1).max(254).parse(issuer); z.string().min(1).max(254).parse(account); base32Decode(secret);
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?${new URLSearchParams({
    secret, issuer, algorithm: "SHA1", digits: "6", period: "30",
  }).toString()}`;
}
function atStep(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", secret).update(counter).digest();
  const offset = digest.readUInt8(19) & 15;
  return ((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).toString().padStart(6, "0");
}
export function verify(secret: string, code: string, nowMs: number): number | null {
  if (!TotpCode.safeParse(code).success) return null;
  z.number().int().nonnegative().parse(nowMs);
  const key = base32Decode(secret), current = Math.floor(nowMs / 30000);
  let match: number | null = null;
  for (const step of [current - 1, current, current + 1]) {
    if (step >= 0 && constantEqual(atStep(key, step), code)) match = step;
  }
  return match;
}
