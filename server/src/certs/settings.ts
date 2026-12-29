import { z } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { FileSystem } from "../adapters/fs";
import { createSettingsStore, AcmeSettingsSchema, caBundlePath as resolveCaBundle } from "../settings";
import { ApiError } from "../hosts/http";
import { CertificateError } from "./types";

export { AcmeSettingsSchema };
export type AcmeSettings = z.infer<typeof AcmeSettingsSchema>;
export function caBundlePath(path: string, dataDir: string, files: FileSystem): string {
  try { return resolveCaBundle(path, dataDir, files); }
  catch (error) {
    if (!(error instanceof ApiError)) throw error;
    throw new CertificateError("validation", "CA bundle must be an existing regular file confined under /data");
  }
}
export function createAcmeSettings(db: DatabaseConnection, files: FileSystem, dataDir: string, now: () => Date) {
  const store = createSettingsStore(db, files, dataDir, now);
  return { read: store.readAcme, write(input: unknown): AcmeSettings {
    try { return store.writeAcme(input); }
    catch (error) {
      if (!(error instanceof ApiError)) throw error;
      throw new CertificateError("validation", "CA bundle must be an existing regular file confined under /data");
    }
  } };
}
