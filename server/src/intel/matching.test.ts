import { expect, test } from "bun:test";
import { advisoryStatus, compareVersions, fixedVersion, inRange, isNewer, severity } from "./matching";
import { cvssScore } from "./extractors/cvss";

test.each([
  ["nginx", "1.30.6", "release-1.31.7", false], ["nginx", "1.30.6", "1.9.10", false],
  ["nginx", "1.30.6", "release-1.30.7", true], ["nginx", "1.30.6", "1.32.0", true],
  ["nginx", "1.31.6", "1.31.7", true], ["nginx", "1.31.6", "1.32.0", true],
  ["openssl", "3.5.9", "openssl-3.5.10", true], ["openssl", "1.1.1z", "1.1.1aa", true],
  ["openssl", "3.5.9", "3.5.9", false], ["openssl", "3.5.9", "3.5.8", false],
  ["openssl", "3.5.9", "3.6.0", false], ["openssl", "3.5.9", "openssl-4.1.0", false],
  ["openssl", "3.5.9", "3.4.99", false], ["openssl", "openssl-3.5.9", "v3.6.1", false],
  ["openssl-cli", "v3.5.9", "openssl-3.5.10", true], ["openssl-cli", "3.5.9", "4.0.0", false],
  ["pcre2", "pcre2-10.49", "pcre2-10.50", true], ["zlib", "v1.3.2", "1.3.2", false],
  ["bun", "1.4.2", "bun-v1.4.3", true], ["bun-musl", "1.4.2", "bun-v1.4.1", false],
  ["go", "go1.27.3", "go1.28rc1", false], ["go", "1.28rc2", "go1.28.0", true],
  ["bouncer", "1.2.3", "1.2.4-rc1", false], ["npc", "1.0.0", "1.1.0-beta.1", false],
  ["npc", "1.0.0", "1.1.0-alpha1", false], ["npc", "1.0.0-rc1", "1.1.0-beta.1", true],
  ["coreruleset", "v4.0.0-rc1", "v4.0.0", true], ["lua-nginx", "v0.10.32rc7", "v0.10.32rc10", true],
  ["resty-core", "v0.1.35rc2", "v0.1.35", true], ["luajit", "v2.1-20261023", "v2.1-20261024", true],
  ["lua-cjson", "2.1.0.19", "2.1.0.20", true], ["resty-lrucache", "v0.15", "v0.16", true],
  ["lego-amd64", "v5.6.0", "v5.7.0", true], ["npc", "1.0.0+abc", "1.0.0+def", false],
  ["nginx", "1.0.0", "invalid", false], ["ngx-brotli", "53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1", "v1.0.0", false],
  ["geoip", "2026-09", "2026-10", true], ["cloudflare", "2026-09-29T00:00:00.000Z", "2026-10-30-012345abcdef", true],
  ["musl", "1.2.6-r3", "v1.2.6", false], ["libgcc-arm64", "15.2.0-r5", "15.2.0", false],
  ["musl", "1.2.6-r3", "1.2.7-r0", true], ["tzdata", "2026e-r0", "2026e", false], ["tzdata", "2026e-r0", "2026f", true],
  ["ca-certificates", "20261020-r0", "20191127", false], ["ca-certificates", "20261020-r0", "20261101", true],
] as const)("%s %s → %s newer=%s", (component, shipped, candidate, expected) => {
  expect(isNewer(component, shipped, candidate)).toBe(expected);
});
test("range boundaries, multiple branches, legacy patches, operator ignore and expiry", () => {
  const ranges = [{ introduced: "3.0.0", fixed: "3.0.21" }, { introduced: "3.5.0", fixed: "3.5.7" }];
  expect(advisoryStatus("openssl", "3.5.6", ranges)).toBe("open");
  expect(advisoryStatus("openssl", "3.5.7", ranges)).toBe("fixed_in_image");
  expect(fixedVersion("openssl", "3.5.6", ranges)).toBe("3.5.7");
  expect(advisoryStatus("openssl", "1.0.0", ranges)).toBe("not_affected");
  expect(inRange("nginx", "1.30.5", { introduced: "1.30.0", lastAffected: "1.30.5" })).toBe(true);
  expect(inRange("nginx", "1.30.6", { exact: "1.30.5" })).toBe(false);
  expect(inRange("nginx", "1.30.6", { exact: "release-1.30.6" })).toBe(true);
  const now = new Date("2026-10-30T00:00:00Z");
  expect(advisoryStatus("openssl", "3.5.6", ranges, { status: "ignored", ignoredUntil: null }, now)).toBe("ignored");
  expect(advisoryStatus("openssl", "3.5.6", ranges, { status: "ignored", ignoredUntil: "2026-10-31T00:00:00Z" }, now)).toBe("ignored");
  expect(advisoryStatus("openssl", "3.5.6", ranges, { status: "ignored", ignoredUntil: now.toISOString() }, now)).toBe("open");
  expect(advisoryStatus("openssl", "3.5.9", ranges, { status: "ignored", ignoredUntil: now.toISOString() }, now)).toBe("fixed_in_image");
  for (const invalid of ["1.2.3\n", "1.2.3;bad", "1.".repeat(10000), "9007199254740993.2.3", "1.2.3junk"]) expect(compareVersions("npc", invalid, "1.0.0")).toBeNull();
});
test.each([
  ["nginx", "1.30.6", [{ introduced: "1.0.0", lastAffected: "1.30.5" }], "not_affected"],
  ["nginx", "1.30.6", [{ introduced: "0", limit: "1.30.6" }], "not_affected"],
  ["nginx", "1.30.6", [{ introduced: "0", fixed: "1.30.6" }], "fixed_in_image"],
  ["nginx", "1.30.6", [{ introduced: "0", lastAffected: "1.30.6" }], "open"],
  ["nginx", "1.30.6", [{ exact: "1.30.5" }], "not_affected"],
  ["nginx", "1.30.6", [{ introduced: "1.30.7" }], "not_affected"],
  ["nginx", "1.30.6", [{ introduced: "1.0.0", lastAffected: "1.20.0" }, { introduced: "1.30.0", lastAffected: "1.30.5" }], "not_affected"],
  ["luajit", "v2.1-20261023", [{ introduced: "0", lastAffected: "2.1.0" }], "not_affected"],
  ["luajit", "v2.1-20261023", [{ introduced: "0", lastAffected: "unknown" }], null],
  ["nginx", "unknown", [{ introduced: "0", fixed: "1.30.6" }], null],
  ["nginx", "1.30.6", [{ introduced: "unknown", lastAffected: "1.30.5" }], null],
  ["nginx", "1.30.6", [{ introduced: "0", lastAffected: "1.30.7" }, { exact: "unparseable" }], null],
] as const)("%s %s advisory status %j = %s", (component, shipped, ranges, expected) => {
  expect(advisoryStatus(component, shipped, [...ranges])).toBe(expected);
});
test("CVSS scores and boundary severities, unknown defaults to medium", () => {
  expect([null, 0, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(severity)).toEqual(["medium", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
  expect(cvssScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
  expect(cvssScore("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")).toBe(9.9);
  expect(cvssScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBe(0);
  expect(cvssScore("7.5")).toBe(7.5);
  for (const invalid of ["CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AV:N", "11", "NaN"]) expect(cvssScore(invalid)).toBeNull();
});

test.each([
  ["1.2.6-r3", "1.2.6-r4", -1], ["15.2.0-r5", "15.2.0-r6", -1],
  ["15.2.0-r9", "15.2.0-r10", -1], ["1.2.6-r10", "1.2.6-r2", 1],
  ["20261020-r0", "20261021-r0", -1], ["2026e-r0", "2026f-r0", -1], ["2026e-r0", "2026e-r1", -1],
  ["1.0_alpha1", "1.0_beta1", -1], ["1.0_beta1", "1.0_pre1", -1], ["1.0_pre1", "1.0_rc1", -1],
  ["1.0_rc2", "1.0_rc10", -1], ["1.0_rc1-r99", "1.0-r0", -1], ["1.0", "1.0_cvs", -1],
  ["1.0_cvs", "1.0_svn", -1], ["1.0_svn", "1.0_git", -1], ["1.0_git", "1.0_hg", -1], ["1.0_hg", "1.0_p", -1],
  ["1.0_p2", "1.0_p10", -1], ["1.0_p1-r10", "1.0_p2-r0", -1], ["1.0_git20261102", "1.0_git20261103", -1],
  ["1.0_rc1_p2", "1.0_rc1_p10", -1], ["1.0-r0", "1.0", 0], ["1.0-r01", "1.0-r1", 0],
  ["1.01", "1.1", -1], ["1.9", "1.10", -1], ["1.0", "1.0.0", -1],
] as const)("apk %s vs %s = %i (all runtime components and aliases)", (left, right, expected) => {
  for (const component of ["musl", "libgcc", "libstdcxx", "ca-certificates", "tzdata", "libgcc-arm64"]) {
    expect(compareVersions(component, left, right)).toBe(expected);
    expect(compareVersions(component, right, left)).toBe(expected === 0 ? 0 : -expected);
  }
});
test("apk rejects invalid versions and treats package revisions and postrelease suffixes as stable updates", () => {
  for (const value of ["v1.2.6", "1.2.6-r", "1.2.6-r-1", "1.0_unknown1", "1..0", "1.2.6\n", "1.0-r0-r1", "x".repeat(65)]) {
    expect(compareVersions("musl", value, "1.2.6-r3")).toBeNull();
  }
  expect(isNewer("musl", "1.2.6-r3", "1.2.6-r4")).toBe(true);
  expect(isNewer("musl", "1.2.6-r3", "1.2.7_rc1-r0")).toBe(false);
  expect(isNewer("musl", "1.2.6_rc1-r0", "1.2.6_rc2-r0")).toBe(true);
  expect(isNewer("musl", "1.2.6-r3", "1.2.6_p1-r0")).toBe(true);
  expect(isNewer("musl", "1.2.6-r3", "1.2.6_git20261102-r0")).toBe(true);
});
