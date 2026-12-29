import { expect, test } from "bun:test";
import { z } from "@npc/shared";
import { githubSources, urls } from "./sources";
import { advisoryStatus } from "./matching";
import * as github from "./extractors/github";
import * as nginx from "./extractors/nginx";
import * as openssl from "./extractors/openssl";
import * as osv from "./extractors/osv";
import * as nvd from "./extractors/nvd";
import * as hub from "./extractors/hub";
import * as dbip from "./extractors/dbip";
import * as cloudflare from "./extractors/cloudflare";
import * as manifest from "./extractors/manifest";
import { plain } from "./extractors/common";
export const fixture = async (name: string) => Buffer.from(await Bun.file(new URL(`fixtures/${name}`, import.meta.url)).arrayBuffer());
const context = { component: "nginx", version: "1.30.6", now: new Date("2026-10-30T12:00:00Z"), url: urls.nginx };
test("captured GitHub tag and release JSON produces only recognized version tags", async () => {
  for (const [component, file] of [["nginx", "github-tags.json"], ["openssl", "github-releases.json"],
    ["lego", "github-lego.json"]]) {
    const source = githubSources.find((source) => source.component === component); if (!source || !file) throw new Error("Fixture source missing");
    const result = github.extract(await fixture(file), { ...context, source });
    expect(result.releases?.length).toBeGreaterThan(0);
    expect(result.releases?.every((item) => !item.version.includes("release-") && item.url?.startsWith("https://github.com/"))).toBe(true);
    expect(() => github.extract(Buffer.from('{"message":"rate limited"}'), { ...context, source })).toThrow();
    expect(() => github.extract(Buffer.from('[{"name":"unexpected","commit":{"sha":"' + "a".repeat(40) + '"}}]'), { ...context, source: { ...source, kind: "github_tags" } })).toThrow();
  }
  const go = githubSources.find((source) => source.component === "go")!;
  expect(github.extract(await fixture("github-go-refs.json"), { ...context, component: "go", source: go }).releases?.length).toBeGreaterThan(0);
});
test("nginx fixture supports stable fixes, all-version records and excludes Windows-only advisories", async () => {
  const result = nginx.extract(await fixture("nginx.html"), context);
  expect(result.advisories?.length).toBeGreaterThan(30);
  const advisory = result.advisories?.find((item) => item.id === "CVE-2026-15176"); expect(advisory).toBeDefined();
  expect(result.advisories?.find((item) => item.id === "CVE-2009-4487")?.severity).toBe("low");
  expect(advisoryStatus("nginx", "1.30.6", advisory?.ranges ?? [])).toBe("fixed_in_image");
  expect(advisoryStatus("nginx", "1.30.5", advisory?.ranges ?? [])).toBe("open");
  expect(() => nginx.extract(Buffer.from("<html>maintenance</html>"), context)).toThrow();
  expect(() => nginx.extract(Buffer.from("nginx security advisories<li>CVE-2026-12345<br>Vulnerable: weird</li>"), context)).toThrow();
});
test.each([ ["major", "high"], ["medium", "medium"], ["low", "low"], ["none", "low"], ["", "medium"] ] as const)("nginx severity word '%s' maps to %s against the captured page", async (word, expected) => {
  const html = (await fixture("nginx.html")).toString().replace(/Severity: (?:<b>)?(?:major|medium|low|none|minor)(?:<\/b>)?/g, word ? `Severity: ${word}` : "");
  expect(nginx.extract(Buffer.from(html), context).advisories?.every((item) => item.severity === expected)).toBe(true);
});
test("GitHub release extraction preserves prerelease flags independently of tag version text and skips drafts", () => {
  const source = githubSources.find((item) => item.component === "bouncer")!;
  const result = github.extract(Buffer.from(JSON.stringify([
    { tag_name: "v1.2.4", draft: false, prerelease: true, published_at: null, html_url: "https://github.com/example/release" },
    { tag_name: "v1.2.5", draft: true, prerelease: false, published_at: null, html_url: "https://github.com/example/release" },
  ])), { ...context, source });
  expect(result.releases).toHaveLength(1); expect(result.releases?.[0]).toMatchObject({ version: "1.2.4", prerelease: true });
});
test("OpenSSL HTML index admits only fixed-origin CVE basenames and JSON 5 affected versions", async () => {
  const names = openssl.index(await fixture("openssl-index.html")); expect(names.length).toBe(25);
  expect(names.some((name) => name.includes("statements"))).toBe(false);
  expect(() => openssl.index(Buffer.from('<a href="https://evil.test/cve-2026-1234.json">CVE</a>'))).toThrow();
  const listed = ["2026-9076", "2025-15467", "2026-95690", "2026-120664", "2026-9076"].map((name) => `<a href="cve-${name}.json">CVE</a>`).join("");
  expect(openssl.index(Buffer.from(listed))).toEqual(["cve-2026-120664.json", "cve-2026-95690.json", "cve-2026-9076.json", "cve-2025-15467.json"]);
  const result = openssl.extract(await fixture("openssl-cve.json"), { ...context, component: "openssl", version: "3.5.9", url: urls.openssl });
  expect(result.advisories?.[0]).toMatchObject({ id: "CVE-2026-9076", severity: "low", cvss: null });
  expect(advisoryStatus("openssl", "3.5.6", result.advisories?.[0]?.ranges ?? [])).toBe("open");
  expect(advisoryStatus("openssl", "3.5.9", result.advisories?.[0]?.ranges ?? [])).toBe("fixed_in_image");
});
test("OpenSSL records match under both published product names and reject other products", async () => {
  const text = (await fixture("openssl-cve.json")).toString(), options = { ...context, component: "openssl", version: "3.5.9", url: urls.openssl };
  const named = (product: string) => openssl.extract(Buffer.from(text.replaceAll('"product": "OpenSSL"', `"product": "${product}"`)), options);
  expect(named("OpenSSL Library")).toEqual(named("OpenSSL"));
  expect(advisoryStatus("openssl", "3.5.6", named("OpenSSL Library").advisories?.[0]?.ranges ?? [])).toBe("open");
  expect(() => named("OpenSSL FIPS Provider")).toThrow("No OpenSSL affected ranges parsed");
});
test("OpenSSL severity follows the published rating and falls back to the score, then to medium", async () => {
  const text = (await fixture("openssl-cve.json")).toString(), options = { ...context, component: "openssl", version: "3.5.9", url: urls.openssl };
  const rated = (metrics: unknown) => {
    const record = JSON.parse(text) as { containers: { cna: { metrics?: unknown } } }; record.containers.cna.metrics = metrics;
    return openssl.extract(Buffer.from(JSON.stringify(record)), options).advisories?.[0];
  };
  const rating = (value: string) => ({ format: "other", other: { type: "https://openssl-library.org/policies/general/security-policy/", content: { text: value } } });
  for (const [value, expected] of [["Critical", "critical"], ["High", "high"], ["Moderate", "medium"], ["MODERATE", "medium"], ["Low", "low"], ["Low ", "low"], ["unknown", "medium"], ["", "medium"]] as const)
    expect(rated([rating(value)])).toMatchObject({ severity: expected, cvss: null });
  expect(rated([rating("Low"), { cvssV3_1: { baseScore: 9.8 } }])).toMatchObject({ severity: "low", cvss: 9.8 });
  expect(rated([rating("unknown"), { cvssV3_1: { baseScore: 7.5 } }])).toMatchObject({ severity: "high", cvss: 7.5 });
  expect(rated([{ format: "other", other: { type: "x", content: { score: 1 } } }])).toMatchObject({ severity: "medium", cvss: null });
  expect(rated(undefined)).toMatchObject({ severity: "medium", cvss: null });
});
test("captured OSV batch/detail and NVD JSON validate shapes and ranges", async () => {
  expect(osv.batch(await fixture("osv-batch.json"), 1)[0]?.length).toBeGreaterThan(0);
  expect(() => osv.batch(Buffer.from('{"results":[]}'), 1)).toThrow();
  const result = osv.extract(await fixture("osv.json"), { ...context, component: "go", version: "1.23.4", purl: "pkg:golang/stdlib", packageName: "stdlib", ecosystem: "Go" });
  expect(result.advisories?.[0]?.id).toBe("GO-2025-3373");
  expect(advisoryStatus("go", "1.23.4", result.advisories?.[0]?.ranges ?? [])).toBe("open");
  expect(advisoryStatus("go", "1.23.5", result.advisories?.[0]?.ranges ?? [])).toBe("fixed_in_image");
  const n = nvd.extract(await fixture("nvd.json"), { ...context, cpe: "cpe:2.3:a:f5:nginx_open_source" });
  expect(n.nextIndex).toBeNull(); expect(n.advisories?.[0]).toMatchObject({ id: "CVE-2024-7347", severity: "medium" });
  expect(n.advisories?.[0]?.publishedAt).toBe("2024-08-14T15:15:31.870Z");
  expect(() => nvd.extract(Buffer.from('{"vulnerabilities":[]}'), { ...context, cpe: "cpe:2.3:a:f5:nginx_open_source" })).toThrow();
});
test("hub baseline/new vpatch detection, DB-IP metadata, Cloudflare body compare and manifest", async () => {
  const bytes = await fixture("hub.json"), baseline = hub.extract(bytes, context);
  expect(baseline.added).toEqual([]);
  const next = hub.extract(bytes, { ...context, previous: {} }); expect(next.added.length).toBeGreaterThan(0); expect(next.vpatches.length).toBeGreaterThan(0);
  expect(hub.extract(bytes, { ...context, previous: baseline.items }).added).toEqual([]);
  const headers = z.record(z.string(), z.string()).parse(JSON.parse((await fixture("dbip.json")).toString()) as unknown);
  const modified = Object.entries(headers).find(([name]) => name.toLowerCase() === "last-modified")?.[1];
  expect(dbip.extract(Buffer.from(JSON.stringify({ lastModified: modified })), { ...context, url: "https://download.db-ip.com/free/dbip-country-lite-2026-10.mmdb.gz" }).releases?.[0]?.version).toBe("2026-10");
  for (const family of ["v4", "v6"]) {
    const bytes = await fixture(`cloudflare-${family}.txt`), ctx = { ...context, url: `https://www.cloudflare.com/ips-${family}` };
    const first = cloudflare.extract(bytes, ctx); expect(first.releases).toHaveLength(1);
    expect(cloudflare.extract(bytes, { ...ctx, previous: first.body }).releases).toEqual([]);
  }
  expect(manifest.extract(Buffer.from('{"version":"0.2.0","url":"https://example.com/releases/0.2.0","notes":"New release"}'), { ...context, component: "npc" }).releases?.[0]?.version).toBe("0.2.0");
});
test("every extractor fails closed for malformed input", () => {
  const bad = Buffer.from("not a response");
  for (const parse of [() => nginx.extract(bad, context), () => openssl.extract(bad, context), () => openssl.index(bad),
    () => osv.batch(bad, 1), () => osv.extract(bad, { ...context, purl: "pkg:npm/x", packageName: "x", ecosystem: "npm" }),
    () => nvd.extract(bad, { ...context, cpe: "cpe:2.3:a:f5:nginx_open_source" }), () => hub.extract(bad, context), () => dbip.extract(bad, context),
    () => cloudflare.extract(bad, context), () => manifest.extract(bad, context)]) expect(parse).toThrow();
  expect(plain("\u0000\u202e<script>hostile</script>\n" + "a".repeat(1000))).not.toMatch(/\p{C}|[<>]/u);
  expect(plain("x".repeat(1000))).toHaveLength(500);
});
