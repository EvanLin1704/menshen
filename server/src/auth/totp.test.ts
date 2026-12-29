import { describe, expect, test } from "bun:test";
import { base32Decode, base32Encode, generateSecret, otpauthUrl, verify } from "./totp";
import { TEST_SECRET } from "./test-fixture";

describe("RFC 6238 SHA-1 vectors truncated to six digits", () => {
  for (const [seconds, code] of [[59, "287082"], [1111111109, "081804"], [1111111111, "050471"],
    [1234567890, "005924"], [2000000000, "279037"], [20000000000, "353130"]] as const) {
    test(String(seconds), () => expect(verify(TEST_SECRET, code, seconds * 1000)).toBe(Math.floor(seconds / 30)));
  }
  test("window is exactly ±1 and malformed codes are refused", () => {
    expect(verify(TEST_SECRET, "287082", 89000)).toBe(1);
    expect(verify(TEST_SECRET, "287082", 29000)).toBe(1);
    expect(verify(TEST_SECRET, "287082", 90000)).toBeNull();
    expect(verify(TEST_SECRET, "287082\n", 59000)).toBeNull();
    expect(verify(TEST_SECRET, "12345", 59000)).toBeNull();
  });
  test("canonical base32 and encoded otpauth labels", () => {
    expect(base32Encode(Buffer.from("12345678901234567890"))).toBe(TEST_SECRET);
    expect(base32Decode(TEST_SECRET).toString()).toBe("12345678901234567890");
    for (const [plain, encoded] of [["f", "MY"], ["fo", "MZXQ"], ["foo", "MZXW6"], ["foob", "MZXW6YQ"], ["fooba", "MZXW6YTB"], ["foobar", "MZXW6YTBOI"]] as const) {
      expect(base32Encode(Buffer.from(plain))).toBe(encoded);
      expect(base32Decode(encoded).toString()).toBe(plain);
    }
    expect(() => base32Decode("MZ")).toThrow();
    expect(() => base32Decode("lowercase")).toThrow();
    expect(generateSecret()).toMatch(/^[A-Z2-7]{32}$/);
    expect(generateSecret()).not.toBe(generateSecret());
    const url = new URL(otpauthUrl("NPC & test", "a+b@example.com", TEST_SECRET));
    expect(url.searchParams.get("secret")).toBe(TEST_SECRET);
    expect(url.searchParams.get("issuer")).toBe("NPC & test");
    expect(url.pathname).toContain("a%2Bb%40example.com");
  });
});
