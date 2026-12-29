import { BackupFileNameSchema } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";

export function archiveName(path: string): string {
  let name = "";
  for (const byte of Buffer.from(path)) {
    const char = String.fromCharCode(byte);
    name += /[a-z0-9./-]/.test(char) ? char : `_${byte.toString(16).padStart(2, "0")}`;
  }
  return BackupFileNameSchema.parse(name);
}
export function dataName(name: string): string {
  BackupFileNameSchema.parse(name);
  const bytes: number[] = [];
  for (let i = 0; i < name.length; i++) {
    if (name.charAt(i) === "_") {
      const hex = name.slice(i + 1, i + 3);
      if (!/^[a-f0-9]{2}$/.test(hex)) throw new Error("Invalid archive path");
      bytes.push(Number.parseInt(hex, 16)); i += 2;
    } else bytes.push(name.charCodeAt(i));
  }
  const path = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  if (path.includes("\0") || path.includes("\\") || archiveName(path) !== name || !included(path)) throw new Error("Invalid archive path");
  return path;
}
export function included(path: string): boolean {
  if (path.split("/").some((part) => !part || part === "." || part === "..")) return false;
  return ["npc.sqlite", "keys/master.key", "crowdsec/online_api_credentials.yaml"].includes(path) ||
    path.startsWith("certs/") || path.startsWith("trusted-proxies/") ||
    (path.startsWith("acme/") && path !== "acme/webroot" && !path.startsWith("acme/webroot/")) || /^geoip\/[^/]+\.mmdb$/.test(path);
}
export function directory(files: FileSystem, path: string): boolean {
  try { files.list(path); return true; }
  catch (error) { if (error instanceof Error && "code" in error && error.code === "ENOTDIR") return false; throw error; }
}
