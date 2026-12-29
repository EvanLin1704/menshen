import { Password, Username, z } from "@npc/shared";

const hashFormats = [
  /^\$2[aby]\$(?:0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}(?![\s\S])/,
  /^\$(?:apr1|1)\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}(?![\s\S])/,
  /^\$[56]\$[./A-Za-z0-9=$]{45,120}(?![\s\S])/,
  /^\{S?SHA\}[A-Za-z0-9+/=]{24,100}(?![\s\S])/,
];
export const PasswordHash = z.string().max(256).refine((value) => hashFormats.some((format) => format.test(value)), "Unsupported htpasswd hash format");

export async function hashPassword(password: string): Promise<string> {
  const value = Password.parse(password);
  if (Buffer.byteLength(value, "utf8") > 72 || value.includes("\0")) throw new Error("Basic-auth passwords must be NUL-free and at most 72 UTF-8 bytes");
  return PasswordHash.parse(await Bun.password.hash(value, { algorithm: "bcrypt", cost: 10 }));
}
export function htpasswd(entries: readonly { username: string; passwordHash: string }[]): string {
  const seen = new Set<string>();
  return entries.map((entry) => {
    const username = Username.parse(entry.username);
    if (seen.has(username)) throw new Error("Duplicate basic-auth username");
    seen.add(username);
    return `${username}:${PasswordHash.parse(entry.passwordHash)}\n`;
  }).join("");
}
export async function createHtpasswdEntry(username: string, password: string): Promise<string> {
  Username.parse(username);
  return htpasswd([{ username, passwordHash: await hashPassword(password) }]);
}
