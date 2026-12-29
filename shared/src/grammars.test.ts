import { describe, expect, test } from "bun:test";
import {
  AdvancedConfig, Cidr, DomainName, DomainNames, Email, ForwardHost, Hostname, HttpUrl, IpAddress,
  LocationPath, Name, Password, Port, RecoveryCode, TotpCode, Username, grammarMessages, z,
} from "./index";

const longestDomain = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
const injections = ["a.com;", "a.com\nproxy_pass", "a.com\\nproxy_pass", "a.com{", "$host", "a\\com", "a.com\n", "a.com\r", "a.com\0"];
const cases: { name: string; schema: z.ZodType; valid: unknown[]; invalid: unknown[] }[] = [
  { name: "DomainName", schema: DomainName,
    valid: ["a.com", "localhost", "xn--bcher-kva.example", "*.a.example", longestDomain],
    invalid: [...injections, "B.com", "例子.com", "bücher.example", "a.com.", `${longestDomain}a`, "*.a.*.b", "*.com", "*.*.a.com", "a..com", "-a.com", "a-.com", `${"a".repeat(64)}.com`, ""] },
  { name: "DomainNames", schema: DomainNames,
    valid: [["a.com"], ["a.com", "*.a.com"], Array.from({ length: 100 }, (_, i) => `a${i}.com`)],
    invalid: [[], ["a.com", "a.com"], ["a.com;"], Array.from({ length: 101 }, (_, i) => `a${i}.com`)] },
  { name: "Hostname", schema: Hostname,
    valid: ["localhost", "a.b", "xn--bcher-kva.example", longestDomain],
    invalid: [...injections, "*.a.com", "A.com", "a.com.", "中文.com", `${longestDomain}a`] },
  { name: "IpAddress", schema: IpAddress,
    valid: ["0.0.0.0", "255.255.255.255", "::", "::1", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "::ffff:192.0.2.1"],
    invalid: ["256.0.0.1", "01.2.3.4", "127.1", "2130706433", "[::1]", "fe80::1%eth0", "1::2::3", "1:2:3:4:5:6:7:8:9", "::ffff:999.1.1.1", "127.0.0.1\n", "::1\n", "localhost"] },
  { name: "Port", schema: Port, valid: [1, 80, 65535], invalid: [0, -1, 65536, 1.5, "80", null, true, Number.NaN, Number.POSITIVE_INFINITY] },
  { name: "ForwardHost", schema: ForwardHost,
    valid: ["localhost", "upstream.internal", "192.0.2.1", "2001:db8::1", "::1", "::ffff:192.0.2.1"],
    invalid: [...injections, "*.a.com", "https://a.com", "a.com/path", "a.com:80", "[::1]", "a com", "a\"com", "a'com", "a}com", "a#com", "a\tcom", "例子.com", "01.2.3.4", "999.1.2.3", "127.1", "a.com."] },
  { name: "LocationPath", schema: LocationPath,
    valid: ["/", "/api/v1", "/a._~!&()*+,=:@%-", "/a%20b", `/${"a".repeat(511)}`],
    invalid: ["/a;b", "/a b", "/a{", "/a}", "/a$", "/a#", "/a'", "/a\"", "/a\\b", "/a\n", "/a\t", "/中文", "^~ /a", "= /a", "~ /a", "a", `/${"a".repeat(512)}`] },
  { name: "Cidr", schema: Cidr,
    valid: ["192.0.2.1", "0.0.0.0/0", "192.0.2.1/32", "::", "::/0", "2001:db8::/128", "::ffff:192.0.2.1/128"],
    invalid: ["192.0.2.1/33", "::/129", "::/-1", "::/01", "::/1.5", "::/", "::/1/2", "::/1\n", "[::1]/128", "fe80::1%eth0/64", "localhost/24", "1.2.3.999/32", "01.2.3.4/24", "all", "192.0.2.1/24;"] },
  { name: "HttpUrl", schema: HttpUrl,
    valid: ["http://localhost", "https://a.com:65535/a?b=c", "http://192.0.2.1:80/", "https://[2001:db8::1]:443/a", "https://[::ffff:192.0.2.1]/", "https://xn--bcher-kva.example/a%20b", `https://a.com/${"a".repeat(2034)}`],
    invalid: ["ftp://a.com", "//a.com", "https://*.a.com", "https://a.com.", "https://A.com", "https://例子.com", "https://user:pass@a.com", "https://a.com#fragment", "https://a.com:0", "https://a.com:65536", "https://a.com:", "https://[::1", "https://::1/", "https://a.com/a b", "https://a.com/a\n", "https://a.com\\evil", "https://127.1", "https://0177.0.0.1", "https://0x7f000001", "https://%61.com", `https://a.com/${"a".repeat(2035)}`] },
  { name: "Email", schema: Email,
    valid: ["user@example.com", "User+tag@example.com", "a!#$%&'*+-/=?^_`{|}~@example.com", "a@LOCALHOST", `${"a".repeat(64)}@example.com`],
    invalid: ["a..b@example.com", ".a@example.com", "a.@example.com", "Name <a@example.com>", "a\n@example.com", "a@example.com\n", "a@例子.com", "a@@example.com", "\"a b\"@example.com", `${"a".repeat(65)}@example.com`, `a@${longestDomain}`, "a@-example.com", "a@example.com."] },
  { name: "AdvancedConfig", schema: AdvancedConfig,
    valid: ["", "add_header X-Test yes;\n", "a".repeat(65536), "é".repeat(32768), "😀".repeat(16384)],
    invalid: ["a\0b", "a".repeat(65537), "é".repeat(32769), "\ud800", "\udfff"] },
  { name: "Name", schema: Name, valid: ["Proxy", "  Proxy  ", "站台", "a".repeat(100)], invalid: ["", "   ", "a".repeat(101), "a\nb", "a\0b", "a\u007fb", "a\u202eb"] },
  { name: "Username", schema: Username, valid: ["a", "User-1._@", "a".repeat(64)], invalid: ["", "a:b", "a b", "a\n", "a\\b", "中文", "a".repeat(65)] },
  { name: "Password", schema: Password, valid: ["a".repeat(10), "a".repeat(11), "a".repeat(128), "          ", "password\n1"], invalid: ["a".repeat(9), "a".repeat(129), "", 1234567890] },
  { name: "TotpCode", schema: TotpCode, valid: ["000000", "123456"], invalid: [123456, "12345", "1234567", "１２３４５６", "12345\n", "123456\n", "abcdef"] },
  { name: "RecoveryCode", schema: RecoveryCode, valid: ["ABCD-EF23", "7777-AAAA"], invalid: ["abcd-EF23", "ABCD-EF01", "ABCDE-F23", "ABCDEFGH", "ABCD-EF2\n", "ABCD-EF23\n"] },
];

for (const entry of cases) {
  describe(entry.name, () => {
    test("describes its rule", () => expect(entry.schema.description).toBeTruthy());
    test.each(entry.valid.map((value) => ({ value })))("accepts %j", ({ value }) => expect(entry.schema.safeParse(value).success).toBe(true));
    test.each(entry.invalid.map((value) => ({ value })))("rejects %j", ({ value }) => expect(entry.schema.safeParse(value).success).toBe(false));
  });
}
test("domain errors tell the UI to send punycode", () => {
  for (const schema of [DomainName, Hostname, ForwardHost, HttpUrl, Email]) {
    const value = schema === HttpUrl ? "https://例子.com" : schema === Email ? "user@例子.com" : "例子.com";
    const result = schema.safeParse(value);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues.some((issue) => issue.message === grammarMessages.punycode)).toBe(true);
  }
});
test("Name trims its output", () => expect(Name.parse("  Site  ")).toBe("Site"));

test("grammar type and length errors share the exported UI wording", () => {
  for (const entry of cases) {
    const rule = entry.schema.description;
    for (const value of [null, entry.name === "Port" ? 65536 : entry.name === "DomainNames" ? [] : "a".repeat(65537)]) {
      const result = entry.schema.safeParse(value);
      expect(result.success).toBe(false);
      if (!result.success) expect(result.error.issues.some((issue) => issue.message === rule)).toBe(true);
    }
  }
});
