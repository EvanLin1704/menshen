import { expect, test } from "bun:test";
import { password } from "./password";
test("bcrypt 2a/2b/2y verifies through Bun without changing Argon2id writes", async () => {
  const hash = await Bun.password.hash("Imported-password-17", { algorithm: "bcrypt", cost: 4 });
  for (const prefix of ["$2a$", "$2b$", "$2y$"]) {
    const variant = prefix + hash.slice(4);
    expect(await password.verify("Imported-password-17", variant)).toBe(true);
    expect(await password.verify("wrong", variant)).toBe(false);
  }
  expect(await password.verify("value", "$2b$broken")).toBe(false);
  expect(await password.hash("Imported-password-17")).toStartWith("$argon2id$");
});
test("bcrypt hashes from other tools use 72-byte truncation rather than Bun's long-input prehash", async () => {
  const value = "é".repeat(50);
  const hash = await Bun.password.hash(Buffer.from(value).subarray(0, 72), { algorithm: "bcrypt", cost: 4 });
  expect(await password.verify(value, hash)).toBe(true);
  expect(await password.verify("x" + value, hash)).toBe(false);
});
