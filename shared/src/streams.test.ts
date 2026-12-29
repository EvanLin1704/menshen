import { expect, test } from "bun:test";
import { StreamInputSchema, StreamSchema } from "./hosts";

const input = { incomingPort: 19022, forwardingHost: "localhost", forwardingPort: 22, tcpForwarding: true, udpForwarding: true, enabled: true };
const resource = { id: 1, ownerUserId: 1, createdAt: "2026-11-11T00:00:00Z", updatedAt: "2026-11-11T00:00:00Z" };

test("stream protection inputs default, deduplicate and outputs require all security fields", () => {
  expect(StreamInputSchema.parse(input)).toEqual({ ...input, allowedSources: [], crowdsecBans: true, geoMode: "off", geoCountries: [], healthCheck: false });
  const parsed = StreamInputSchema.parse({ ...input, allowedSources: ["203.0.113.0/24", "::1", "203.0.113.0/24"], crowdsecBans: false });
  expect(parsed.allowedSources).toEqual(["203.0.113.0/24", "::1"]);
  expect(StreamSchema.parse({ ...parsed, ...resource }).crowdsecBans).toBe(false);
  for (const field of ["allowedSources", "crowdsecBans", "geoMode", "geoCountries", "healthCheck"]) {
    expect(StreamSchema.safeParse({ ...parsed, ...resource, [field]: undefined }).success).toBe(false);
  }
});

test("stream country modes require valid unique countries when active, on inputs and outputs", () => {
  const base = StreamInputSchema.parse(input);
  for (const geoMode of ["allow", "deny"] as const) {
    expect(StreamInputSchema.parse({ ...input, geoMode, geoCountries: ["TW", "US"] }).geoMode).toBe(geoMode);
    expect(StreamInputSchema.safeParse({ ...input, geoMode }).success).toBe(false);
    expect(StreamSchema.safeParse({ ...base, ...resource, geoMode }).success).toBe(false);
    for (const geoCountries of [["tw"], ["ZZ"], ["TW", "TW"], ["TW; return"], Array(251).fill("TW")]) {
      expect(StreamInputSchema.safeParse({ ...input, geoMode, geoCountries }).success).toBe(false);
      expect(StreamSchema.safeParse({ ...base, ...resource, geoMode, geoCountries }).success).toBe(false);
    }
  }
  expect(StreamInputSchema.safeParse({ ...input, geoMode: "invalid" }).success).toBe(false);
});

test("stream allowed sources validate every CIDR and bound the input to 100 entries", () => {
  for (const source of ["192.0.2.1", "192.0.2.0/24", "::1", "2001:db8::/32", "0.0.0.0/0", "::/0"]) {
    expect(StreamInputSchema.safeParse({ ...input, allowedSources: [source] }).success).toBe(true);
  }
  for (const source of ["192.0.2.0/33", "::/129", "host.test", "all", "127.0.0.1; allow all", "::1\n", "$remote_addr"]) {
    expect(StreamInputSchema.safeParse({ ...input, allowedSources: [source] }).success).toBe(false);
  }
  expect(StreamInputSchema.parse({ ...input, allowedSources: Array.from({ length: 100 }, (_, i) => `192.0.2.${i}`) }).allowedSources).toHaveLength(100);
  expect(StreamInputSchema.safeParse({ ...input, allowedSources: Array(101).fill("::1") }).success).toBe(false);
});
