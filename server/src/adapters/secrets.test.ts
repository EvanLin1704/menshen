import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { createSecretBox, loadOrCreateMasterKey, masterKeyPath } from "./secrets";
import { createTestLayout } from "../testing/fixtures";

test("seal and open round-trip, bind the context and use a fresh nonce per call", () => {
  const box = createSecretBox(randomBytes(32));
  const sealed = box.seal("JBSWY3DPEHPK3PXP", "totp");
  expect(sealed.startsWith("v1.")).toBe(true);
  expect(box.open(sealed, "totp")).toBe("JBSWY3DPEHPK3PXP");
  expect(box.seal("JBSWY3DPEHPK3PXP", "totp")).not.toBe(sealed);
  expect(() => box.open(sealed, "dns")).toThrow();
  expect(box.open(box.seal("", "empty"), "empty")).toBe("");
  expect(box.open(box.seal("密碼 ✓", "unicode"), "unicode")).toBe("密碼 ✓");
});

test("tampered, truncated or foreign sealed values are rejected", () => {
  const box = createSecretBox(randomBytes(32));
  const sealed = box.seal("cloudflare-token", "dns");
  const [version, iv, body, tag] = sealed.split(".") as [string, string, string, string];
  const bytes = Buffer.from(body, "base64url");
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  const flipped = bytes.toString("base64url");
  expect(flipped).not.toBe(body);
  expect(() => box.open([version, iv, flipped, tag].join("."), "dns")).toThrow();
  expect(() => box.open([version, iv, body].join("."), "dns")).toThrow("Unrecognised");
  expect(() => box.open(["v0", iv, body, tag].join("."), "dns")).toThrow("Unrecognised");
  expect(() => box.open([version, "AAAA", body, tag].join("."), "dns")).toThrow("Malformed");
  expect(() => createSecretBox(randomBytes(16)).open(sealed, "dns")).toThrow();
  expect(() => createSecretBox(randomBytes(32)).open(sealed, "dns")).toThrow();
});

test("the master key is created private once and reused afterwards", () => {
  const fixture = createTestLayout();
  try {
    const { config, files } = fixture;
    const first = loadOrCreateMasterKey(config.dataDir, files);
    expect(first.length).toBe(32);
    expect(files.mode(masterKeyPath(config.dataDir))).toBe(0o600);
    expect(loadOrCreateMasterKey(config.dataDir, files).equals(first)).toBe(true);
    files.writeText(masterKeyPath(config.dataDir), randomBytes(8).toString("base64"));
    expect(() => loadOrCreateMasterKey(config.dataDir, files)).toThrow("32-byte key");
  } finally {
    fixture.cleanup();
  }
});
