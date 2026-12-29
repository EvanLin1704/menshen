import { z } from "zod";
import { TimestampSchema } from "./api";
import { Cidr } from "./grammars";
import { AllowlistName, SecurityNote } from "./security";

export const BACKUP_MAX_BYTES = 64 * 1024 * 1024;
export const BackupPassphraseSchema = z.string().min(12).max(128);
export const BackupCreateRequestSchema = z.strictObject({
  currentPassword: z.string().min(1).max(128), passphrase: BackupPassphraseSchema,
});
export const BackupRestoreFieldsSchema = BackupCreateRequestSchema;
export const BackupRestoreResponseSchema = z.strictObject({
  status: z.literal("restarting"), backupCreatedAt: TimestampSchema, appVersion: z.string().min(1).max(100),
});
export const BackupFileNameSchema = z.string().min(1).max(201).regex(/^[a-z0-9][a-z0-9._/-]{0,200}$/)
  .refine((name) => name.split("/").every((part) => part !== ".." && part !== "." && part !== ""));
export const BackupMigrationsSchema = z.array(z.string().max(100).regex(/^\d{4}_[a-z0-9_]+\.sql$/)).max(1000)
  .refine((names) => new Set(names).size === names.length);
export const BackupManifestSchema = z.strictObject({
  formatVersion: z.literal(1), appVersion: z.string().min(1).max(100), createdAt: TimestampSchema,
  hostname: z.string().min(1).max(253).regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/),
  migrations: BackupMigrationsSchema,
  files: z.array(z.strictObject({ name: BackupFileNameSchema, bytes: z.number().int().min(0).max(BACKUP_MAX_BYTES),
    sha256: z.string().regex(/^[a-f0-9]{64}$/) })).max(10000)
    .refine((files) => new Set(files.map((file) => file.name)).size === files.length),
  allowlists: z.array(z.strictObject({ name: AllowlistName, description: SecurityNote,
    entries: z.array(z.strictObject({ value: Cidr, comment: SecurityNote, expiresAt: TimestampSchema.nullable() })).max(10000)
      .refine((entries) => new Set(entries.map((entry) => entry.value)).size === entries.length),
  })).max(1000).refine((lists) => new Set(lists.map((list) => list.name)).size === lists.length),
});
export type BackupManifest = z.infer<typeof BackupManifestSchema>;
export type BackupCreateRequest = z.infer<typeof BackupCreateRequestSchema>;
export type BackupRestoreFields = z.infer<typeof BackupRestoreFieldsSchema>;
export type BackupRestoreResponse = z.infer<typeof BackupRestoreResponseSchema>;
