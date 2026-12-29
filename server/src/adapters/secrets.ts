import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { join } from "node:path";
import type { FileSystem } from "./fs";

export interface SecretBox {
  seal(plain: string, context: string): string;
  open(sealed: string, context: string): string;
}

const VERSION = "v1";
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export function masterKeyPath(dataDir: string): string {
  return join(dataDir, "keys", "master.key");
}

export function loadOrCreateMasterKey(dataDir: string, files: FileSystem): Buffer {
  const path = masterKeyPath(dataDir);
  if (!files.exists(path, "file")) {
    files.mkdir(join(dataDir, "keys"));
    files.writeText(path, `${randomBytes(KEY_BYTES).toString("base64")}\n`, true);
  }
  const key = Buffer.from(files.readText(path).trim(), "base64");
  if (key.length !== KEY_BYTES) throw new Error(`${path} must contain a base64-encoded ${KEY_BYTES}-byte key`);
  return key;
}

const encode = (bytes: Buffer): string => bytes.toString("base64url");
const decode = (text: string): Buffer => Buffer.from(text, "base64url");

export function createSecretBox(key: Buffer): SecretBox {
  if (key.length !== KEY_BYTES) throw new Error(`A secret box needs a ${KEY_BYTES}-byte key`);
  return {
    seal(plain, context) {
      const iv = randomBytes(IV_BYTES);
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(Buffer.from(context, "utf8"));
      const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
      return [VERSION, encode(iv), encode(body), encode(cipher.getAuthTag())].join(".");
    },
    open(sealed, context) {
      const [version, ivText, bodyText, tagText, ...rest] = sealed.split(".");
      if (version !== VERSION || ivText === undefined || bodyText === undefined || tagText === undefined || rest.length > 0) {
        throw new Error("Unrecognised sealed value");
      }
      const iv = decode(ivText);
      const tag = decode(tagText);
      if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error("Malformed sealed value");
      const decipher = createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAAD(Buffer.from(context, "utf8"));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(decode(bodyText)), decipher.final()]).toString("utf8");
    },
  };
}
