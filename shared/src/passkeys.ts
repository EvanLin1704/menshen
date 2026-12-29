import { z } from "zod";
import { IdSchema, JsonValueSchema, TimestampSchema } from "./api";
import type { JsonValue } from "./api";
import { Name } from "./grammars";

export const PasskeyTransportSchema = z.enum(["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"]);
export const PasskeySchema = z.strictObject({
  id: IdSchema, name: Name, createdAt: TimestampSchema, lastUsedAt: TimestampSchema.nullable(),
  transports: z.array(PasskeyTransportSchema).max(7)
    .refine((values) => new Set(values).size === values.length, "Passkey transports must be unique"),
});
export const PasskeyRenameSchema = z.strictObject({ name: Name });
export const PasskeysSchema = z.array(PasskeySchema).max(100);

const webauthnObject = JsonValueSchema.pipe(z.custom<{ [key: string]: JsonValue }>((value) =>
  value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length > 0,
"Provide a nonempty bounded WebAuthn JSON object"));
export const PasskeyRegistrationOptionsSchema = webauthnObject.describe("Bounded opaque WebAuthn registration options; server library validates semantics.");
export const PasskeyRegistrationResponseSchema = webauthnObject.describe("Bounded opaque WebAuthn registration response; server library validates semantics.");
export const PasskeyLoginOptionsSchema = webauthnObject.describe("Bounded opaque WebAuthn authentication options; server library validates semantics.");
export const PasskeyLoginResponseSchema = webauthnObject.describe("Bounded opaque WebAuthn authentication response; server library validates semantics.");

export type Passkey = z.infer<typeof PasskeySchema>;
export type PasskeyRename = z.infer<typeof PasskeyRenameSchema>;
export type PasskeyTransport = z.infer<typeof PasskeyTransportSchema>;
export type PasskeyRegistrationOptions = z.infer<typeof PasskeyRegistrationOptionsSchema>;
export type PasskeyRegistrationResponse = z.infer<typeof PasskeyRegistrationResponseSchema>;
export type PasskeyLoginOptions = z.infer<typeof PasskeyLoginOptionsSchema>;
export type PasskeyLoginResponse = z.infer<typeof PasskeyLoginResponseSchema>;
