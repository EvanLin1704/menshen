import { expect, test } from "bun:test";
import type { RawDecision } from "../../crowdsec/decisions-csv";
import { renderStreamBans, STREAM_BANS_HEADER, STREAM_BANS_LIMIT, validateStreamBans } from "./stream-bans";

const decision = (id: number, value: string, extra: Partial<RawDecision> = {}): RawDecision => ({
  id, value, alertId: id, scope: "Ip", origin: "cscli", reason: "test", type: "ban", expiration: "1h", simulated: false, eventsCount: 1, ...extra,
});

test("stream bans render active IP/range/IPv6 bans, deduplicate and sort validated sources", () => {
  const rows = [decision(1, "2001:db8::1"), decision(2, "203.0.113.0/24", { scope: "rAnGe" }), decision(3, "192.0.2.1"), decision(4, "192.0.2.1"),
    decision(5, "192.0.2.5", { simulated: true }), decision(6, "192.0.2.6", { type: "captcha" }),
    decision(7, "192.0.2.7", { expiration: "-1s" }), decision(8, "192.0.2.8", { expiration: "0s" }),
    decision(9, "1234", { scope: "As" }), decision(10, "192.0.2.10", { type: "allow" })];
  const rendered = renderStreamBans(rows);
  expect(rendered).toEqual({ content: STREAM_BANS_HEADER + "deny 192.0.2.1;\ndeny 2001:db8::1;\ndeny 203.0.113.0/24;\n", count: 3, capped: false });
  expect(validateStreamBans(rendered.content)).toBe(3);
  expect(renderStreamBans([]).content).toBe(STREAM_BANS_HEADER);
  expect(validateStreamBans(STREAM_BANS_HEADER)).toBe(0);
  for (const value of ["::1; allow all", "all", "192.0.2.1\n", "$remote_addr"]) expect(() => renderStreamBans([decision(1, value)])).toThrow();
  for (const content of ["deny all;\n", STREAM_BANS_HEADER + "allow ::1;\n", STREAM_BANS_HEADER + "deny all;\n", STREAM_BANS_HEADER + "deny ::1;"]) {
    expect(() => validateStreamBans(content)).toThrow();
  }
});

test("stream bans cap unique sources at 50000, retaining newest ids before lexical sorting", () => {
  const rows = Array.from({ length: STREAM_BANS_LIMIT + 2 }, (_, i) => decision(i + 1, `10.0.${Math.floor(i / 256)}.${i % 256}`));
  rows.push(decision(100_000, rows[2]!.value));
  const result = renderStreamBans(rows);
  expect(result.capped).toBe(true); expect(result.count).toBe(STREAM_BANS_LIMIT);
  expect(result.content).not.toContain("deny 10.0.0.0;\n"); expect(result.content).not.toContain("deny 10.0.0.1;\n");
  expect(result.content).toContain("deny 10.0.0.2;\n");
  expect(validateStreamBans(result.content)).toBe(STREAM_BANS_LIMIT);
});
