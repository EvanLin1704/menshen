import { expect, test } from "bun:test";
import { REDACTED, TEXT_LIMIT, URI_LIMIT, redactReferer, redactText, redactUri, redactedPath } from "./redact";

function generator(seed: number) {
  let state = seed;
  return (limit: number) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor(state / 4294967296 * limit); };
}

test("URIs keep the path and parameter names and lose every value", () => {
  expect(redactUri("/search?q=hello&page=2")).toBe(`/search?q=${REDACTED}&page=${REDACTED}`);
  expect(redactUri("/a?x=1=2&&y=&z")).toBe(`/a?x=${REDACTED}&&y=${REDACTED}&z`);
  expect(redactUri("/a?b=1?c=2;d=3")).toBe(`/a?b=${REDACTED}`);
  expect(redactUri("/a?%zz=%&q=%E0%A4%A&x=%")).toBe(`/a?%zz=${REDACTED}&q=${REDACTED}&x=${REDACTED}`);
  expect(redactUri("/a?my private text")).toBe(`/a?${REDACTED}`);
  expect(redactUri("/a#frag?token=x")).toBe("/a");
  expect(redactUri("/page;jsessionid=ABC123")).toBe(`/page;jsessionid=${REDACTED}`);
  expect(redactUri("http://user:pass@host.test/x?y=1")).toBe(`http://host.test/x?y=${REDACTED}`);
  expect(redactUri("")).toBe("");
});

test("long mixed path segments are tokens; words, numbers and short ids stay", () => {
  const token = "a1".repeat(16);
  expect(redactUri(`/reset/${token}/done`)).toBe(`/reset/${REDACTED}/done`);
  expect(redactUri(`/reset/%61${token.slice(1)}`)).toBe(`/reset/${REDACTED}`);
  expect(redactUri(`/file/${token}.pdf`)).toBe(`/file/${REDACTED}.pdf`);
  expect(redactUri(`/reset/${token.slice(1)}`)).toBe(`/reset/${token.slice(1)}`);
  expect(redactUri(`/${"a".repeat(40)}/${"1".repeat(40)}`)).toBe(`/${"a".repeat(40)}/${"1".repeat(40)}`);
  expect(redactUri(`/x?${token}`)).toBe(`/x?${REDACTED}`);
  expect(redactUri("/unsubscribe/person@example.test/yes")).toBe(`/unsubscribe/${REDACTED}/yes`);
});

test("referers lose user info, fragment and values", () => {
  expect(redactReferer("https://user:secret@example.test/a?q=private#part")).toBe(`https://example.test/a?q=${REDACTED}`);
  expect(redactReferer("https://a@b@example.test/")).toBe("https://example.test/");
  expect(redactReferer("https://example.test?q=private")).toBe(`https://example.test?q=${REDACTED}`);
});

test("control, bidirectional and invisible characters are removed and lengths are bounded", () => {
  const dirty = "/a\u0000\u001b[31m\u202e\u2066\u200b\u2028\ufeffb?q=1";
  expect(redactUri(dirty)).toBe(`/a[31mb?q=${REDACTED}`);
  expect(redactText("Bot\r\nIgnore\u202e previous")).toBe("BotIgnore previous");
  expect(redactUri(`/${"x".repeat(3000)}`)).toHaveLength(URI_LIMIT);
  expect(redactReferer(`https://e.test/${"x".repeat(3000)}`)).toHaveLength(TEXT_LIMIT);
  expect(redactText(`a${"😀".repeat(300)}`)).toBe(`a${"😀".repeat(99)}…`);
  expect(redactText("😀".repeat(300))).toBe(`${"😀".repeat(99)}…`);
  expect(redactedPath("/admin/x?token=abc")).toBe("/admin/x");
});

test("hostile lengths stay linear", () => {
  const started = performance.now();
  for (const value of ["a".repeat(8192), "a@".repeat(4096), "%40.".repeat(2048), "a1-".repeat(2730), "/;=".repeat(2730)]) for (let run = 0; run < 100; run++) { redactUri(value); redactText(value); }
  expect(performance.now() - started).toBeLessThan(5000);
});

test("property: no parameter value survives for 20000 generated URIs, malformed percent-encoding included", () => {
  const next = generator(20261225);
  const noise = ["%", "%2", "%zz", "%E0%A4%A", "%00", "%26", "%3D", "+", "=", "?", ";", "/", "\u202e", "\u0007", "😀", "'", "\"", "<", " ", "@", ":", "\\"];
  const pick = (values: readonly string[]) => values.at(next(values.length))!;
  for (let run = 0; run < 20000; run++) {
    const secrets: string[] = [];
    const pairs = Array.from({ length: 1 + next(5) }, (_, index) => {
      const secret = `Z${run.toString(36)}Q${index}S${next(1e9).toString(36)}X`;
      secrets.push(secret);
      const padded = Array.from({ length: next(4) }, () => pick(noise)).join("") + secret + Array.from({ length: next(4) }, () => pick(noise)).join("");
      return `p${index}${next(3) ? "" : pick(["%", "%zz", "[]", ".a", "%5B%5D"])}=${padded}`;
    });
    const source = `/${pick(["", "a/b", "%", "%zz/x", "search.php"])}?${pairs.join(next(6) ? "&" : "&&")}`;
    for (const output of [redactUri(source), redactReferer(`https://u:p@example.test${source}`)]) {
      for (const secret of secrets) if (output.includes(secret)) throw new Error(`Value survived: ${JSON.stringify(source)}`);
      if (/[\p{C}\u2028\u2029]/u.test(output)) throw new Error("Control character survived");
    }
    expect(redactUri(source)).toContain(`p0`);
  }
});
