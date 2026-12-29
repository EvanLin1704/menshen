import { describe, expect, test } from "bun:test";
import { HealthzSchema, z } from "./index";

describe("HealthzSchema", () => {
  test("disables Zod JIT globally before schemas are used under CSP", () => {
    expect(z.config().jitless).toBe(true);
  });
  test("parses a valid health response", () => {
    expect(
      HealthzSchema.parse({
        status: "ok",
        version: "0.1.0",
        uptimeSeconds: 1.5,
      }),
    ).toEqual({
      status: "ok",
      version: "0.1.0",
      uptimeSeconds: 1.5,
    });
  });

  test("rejects an invalid health response", () => {
    expect(
      HealthzSchema.safeParse({
        status: "degraded",
        version: "0.1.0",
        uptimeSeconds: -1,
      }).success,
    ).toBe(false);
  });
});
