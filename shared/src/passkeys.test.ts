import { expect, test } from "bun:test";
import * as c from "./index";

const timestamp = "2026-10-30T00:00:00.000Z";
const passkey = { id: 1, name: "Laptop", createdAt: timestamp, lastUsedAt: null, transports: ["internal"] };

test("public passkeys and rename bodies are strict, bounded, and contain no credential material", () => {
  expect<unknown>(c.PasskeySchema.parse(passkey)).toEqual(passkey);
  expect<unknown>(c.PasskeySchema.parse({ ...passkey, lastUsedAt: timestamp, transports: [] }).transports).toEqual([]);
  expect<unknown>(c.PasskeySchema.parse({ ...passkey, transports: c.PasskeyTransportSchema.options }).transports).toHaveLength(7);
  expect<unknown>(c.PasskeyRenameSchema.parse({ name: "  Phone  " })).toEqual({ name: "Phone" });
  for (const patch of [{ id: 0 }, { name: "" }, { name: "x".repeat(101) }, { name: "a\nname" }, { lastUsedAt: "tomorrow" },
    { transports: ["internal", "internal"] }, { transports: ["unknown"] }, { transports: Array(8).fill("usb") },
    { credentialId: "credential" }, { publicKey: "key" }, { counter: 1 }, { userId: 1 }]) {
    expect<unknown>(c.PasskeySchema.safeParse({ ...passkey, ...patch }).success).toBe(false);
  }
  expect<unknown>(c.PasskeyRenameSchema.safeParse({ name: "Phone", id: 1 }).success).toBe(false);
  expect<unknown>(c.PasskeyRenameSchema.safeParse({}).success).toBe(false);
  expect<unknown>(c.PasskeysSchema.safeParse(Array(101).fill(passkey)).success).toBe(false);
});

for (const schema of [c.PasskeyRegistrationOptionsSchema, c.PasskeyRegistrationResponseSchema, c.PasskeyLoginOptionsSchema, c.PasskeyLoginResponseSchema]) {
  test(`${schema.description}: validates opaque objects with every JsonValue bound`, () => {
    const value = { challenge: "opaque", extensions: { futureExtension: [true, 1, null] } };
    expect<unknown>(schema.parse(value)).toEqual(value);
    expect<unknown>(schema.parse({ field: "x".repeat(65536) })).toEqual({ field: "x".repeat(65536) });
    expect<unknown>(schema.safeParse({ field: Array(1000).fill(null) }).success).toBe(true);
    expect<unknown>(schema.safeParse({ ["x".repeat(100)]: null }).success).toBe(true);
    expect<unknown>(schema.safeParse(Object.fromEntries(Array.from({ length: 1000 }, (_, i) => [String(i), null]))).success).toBe(true);
    let nested: c.JsonValue = null;
    for (let depth = 0; depth < 7; depth++) nested = [nested];
    expect<unknown>(schema.safeParse({ field: nested }).success).toBe(true);
    for (const invalid of [null, true, 1, "string", [], {}, { field: undefined }, { field: Number.POSITIVE_INFINITY },
      { field: "x".repeat(65537) }, { field: Array(1001).fill(null) }, { ["x".repeat(101)]: null },
      Object.fromEntries(Array.from({ length: 1001 }, (_, i) => [String(i), null])), { field: [nested] }]) {
      expect<unknown>(schema.safeParse(invalid).success).toBe(false);
    }
  });
}
