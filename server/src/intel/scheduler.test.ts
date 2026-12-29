/* eslint-disable @typescript-eslint/await-thenable -- Bun asynchronous rejects matchers are awaited; the installed matcher declarations return void. */
import { expect, spyOn, test } from "bun:test";
import { CheckResultSchema } from "@npc/shared";
import { APP_VERSION } from "../version";
import { readUpdatesSettings } from "../settings/service";
import { createScheduler, interval } from "./scheduler";
import { createRequester, SourceError } from "./request";
import { githubSources, sources, urls } from "./sources";
import type { Source } from "./sources";
import { fixture, intelFixture } from "./testing";
import { SourceCache } from "./poll";
import { alpinePackagesFor } from "./alpine";
import type { Shipped } from "./inventory";
const github = githubSources.find((source) => source.component === "nginx")!;
const shipped = () => [{ component: "nginx", version: "1.30.6", kind: "image" as const }];
test("Alpine scheduler fetches each architecture once, isolates releases, retains validators and refreshes apk advisory fixes", async () => {
  const f = intelFixture();
  let installed = "1.2.6-r3";
  const base = (): Shipped[] => ["musl", "libgcc", "libstdcxx", "ca-certificates", "tzdata"].flatMap((component) => [component, `${component}-arm64`])
    .map((component) => ({ component, kind: "image", version: component.startsWith("musl") ? installed : component.startsWith("lib") ? "15.2.0-r5" : component.startsWith("tzdata") ? "2026e-r0" : "20261020-r0" }));
  const indexes = new Map([
    ["x86_64", await fixture("alpine-main-x86_64.synthetic.tar.gz")], ["aarch64", await fixture("alpine-main-aarch64.synthetic.tar.gz")],
  ]);
  const detail = await fixture("osv-alpine.synthetic.json"), requests: { url: string; init: RequestInit }[] = [];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db),
    credentials: () => ({ githubToken: "github-only", nvdKey: "nvd-only" }), shipped: base, packages: () => alpinePackagesFor(base()),
    sources: () => sources(f.now(), null, base()).filter((source) => ["alpine_apkindex", "osv"].includes(source.kind)),
    request: createRequester((url, init) => {
      requests.push({ url, init: init ?? {} });
      const headers = new Headers(init?.headers);
      expect(headers.has("Authorization") || headers.has("apiKey")).toBe(false);
      expect(init?.redirect).toBe("error");
      if (url === urls.osv) {
        if (typeof init?.body !== "string") throw new Error("Missing OSV request body");
        const body = JSON.parse(init.body) as { queries: { package: { ecosystem: string; name: string }; version: string }[] };
        expect(body.queries).toEqual(alpinePackagesFor(base()).map((pkg) => ({ package: { ecosystem: "Alpine:v3.24", name: pkg.name }, version: pkg.version })));
        return Promise.resolve(Response.json({ results: body.queries.map((query) => query.package.name === "musl" ?
          { vulns: [{ id: "ALPINE-CVE-2099-10001", modified: "2026-11-02T00:00:00Z" }] } : {}) }));
      }
      if (url === urls.osvDetail + "ALPINE-CVE-2099-10001") return Promise.resolve(new Response(detail));
      expect(headers.get("accept")).toBe("application/octet-stream");
      if (headers.has("If-None-Match")) return Promise.resolve(new Response(null, { status: 304 }));
      const arch = url.split("/").at(-2) ?? "";
      const bytes = indexes.get(arch); if (!bytes) throw new Error("Unexpected fake URL");
      return Promise.resolve(new Response(bytes, { headers: { etag: `"${arch}"`, "last-modified": "Mon, 02 Nov 2026 00:00:00 GMT" } }));
    }) });
  try {
    const definitions = scheduler.definitions();
    expect(definitions.map((item) => item.name)).toEqual(["alpine.main.aarch64", "alpine.main.x86_64", "osv"]);
    expect((await scheduler.check()).results.every((row) => row.status === "ok")).toBe(true);
    const releases = f.store.allReleases(); expect(releases).toHaveLength(10);
    expect(releases.find((item) => item.component === "libgcc")).toMatchObject({ version: "15.2.0-r6", isNewer: true });
    expect(releases.find((item) => item.component === "libgcc-arm64")).toMatchObject({ version: "15.2.0-r5", isNewer: false });
    expect(releases.some((item) => item.version.startsWith("16."))).toBe(false);
    expect(f.store.advisory("CVE-2099-10001")).toMatchObject({ status: "open", fixedVersion: "1.2.6-r4" });
    expect(requests.filter((item) => item.url.startsWith(urls.osvDetail))).toHaveLength(1);
    const timestamps = releases.map((item) => item.seenAt);
    installed = "1.2.6-r4"; f.advance(3600000);
    const second = await scheduler.check();
    expect(second.results.map((item) => item.status)).toEqual(["not_modified", "not_modified", "ok"]);
    expect(f.store.allReleases().map((item) => item.seenAt)).toEqual(timestamps);
    expect(f.store.advisory("CVE-2099-10001")?.status).toBe("fixed_in_image");
    expect(f.store.sources().every((item) => item.consecutiveFailures === 0)).toBe(true);
    expect(f.db.query("SELECT * FROM events WHERE type='advisory'")).toHaveLength(1);
    expect(f.db.query("SELECT json_extract(data, '$.component') AS component FROM events WHERE type='release_available' ORDER BY component")).toEqual([{ component: "libgcc" }, { component: "libstdcxx" }]);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test.each([undefined, "0.0.9"])("nginx cache from %s re-parses once after upgrade, persists low severity, then permits 304", async (appVersion) => {
  const f = intelFixture(), bytes = await fixture("nginx.html");
  const source: Source = { name: "nginx.advisories", component: "nginx", kind: "nginx_advisories", url: urls.nginx };
  const headers: Headers[] = [];
  const make = () => createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped, packages: () => [], sources: () => [source], request: createRequester((_url, init) => {
      const request = new Headers(init?.headers); headers.push(request);
      if (request.has("If-None-Match") || request.has("If-Modified-Since")) return Promise.resolve(new Response(null, { status: 304 }));
      const body = headers.length === 1 ? bytes.toString().replaceAll("Severity: none", "Severity: medium") : bytes;
      return Promise.resolve(new Response(body, { headers: { etag: '"nginx1"', "last-modified": "Fri, 30 Oct 2026 11:00:00 GMT" } }));
    }) });
  let scheduler = make();
  try {
    expect((await scheduler.check()).results[0]?.status).toBe("ok");
    expect(f.store.advisory("CVE-2009-4487")?.severity).toBe("medium");
    f.store.setCache(`source.${source.name}`, appVersion ? { appVersion } : {});
    await scheduler.stop(); scheduler = make();
    expect((await scheduler.check()).results[0]?.status).toBe("ok");
    expect(headers[1]?.has("If-None-Match")).toBe(false); expect(headers[1]?.has("If-Modified-Since")).toBe(false);
    expect(f.store.advisory("CVE-2009-4487")?.severity).toBe("low");
    expect(f.store.cache(`source.${source.name}`, SourceCache)?.appVersion).toBe(APP_VERSION);
    await scheduler.stop(); scheduler = make();
    expect((await scheduler.check()).results[0]?.status).toBe("not_modified");
    expect(headers[2]?.get("If-None-Match")).toBe('"nginx1"'); expect(headers[2]?.has("If-Modified-Since")).toBe(true);
    expect(f.store.advisory("CVE-2009-4487")?.severity).toBe("low");
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("a failed upgrade parse keeps the old cache version and retries without conditional headers", async () => {
  const f = intelFixture(), bytes = await fixture("nginx.html");
  const source: Source = { name: "nginx.advisories", component: "nginx", kind: "nginx_advisories", url: urls.nginx };
  const headers: Headers[] = [];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped, packages: () => [], sources: () => [source], request: createRequester((_url, init) => {
      headers.push(new Headers(init?.headers)); return Promise.resolve(new Response(headers.length === 1 ? "broken page" : bytes));
    }) });
  try {
    scheduler.definitions();
    f.store.saveSource({ ...f.store.source(source.name)!, etag: '"old"', lastModified: "Fri, 30 Oct 2026 11:00:00 GMT" });
    f.store.setCache(`source.${source.name}`, { appVersion: "0.0.9" });
    expect((await scheduler.check()).results[0]?.status).toBe("failed");
    expect(f.store.cache(`source.${source.name}`, SourceCache)?.appVersion).toBe("0.0.9");
    expect((await scheduler.check()).results[0]?.status).toBe("ok");
    expect(headers.every((header) => !header.has("If-None-Match") && !header.has("If-Modified-Since"))).toBe(true);
    expect(f.store.cache(`source.${source.name}`, SourceCache)?.appVersion).toBe(APP_VERSION);
  } finally { await scheduler.stop(); f.cleanup(); }
});

test("conditional 304 touches only source state, release upserts preserve notified_at, digest event dedupes", async () => {
  const f = intelFixture(), bytes = (await fixture("github-tags.json")).toString().replaceAll("release-1.31.", "release-1.30.");
  let checks = 0;
  const requests: RequestInit[] = [];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: createRequester((_url, init) => { requests.push(init ?? {}); return Promise.resolve(++checks === 1 ? new Response(bytes, { headers: { etag: '"v1"', "last-modified": "Fri, 30 Oct 2026 11:00:00 GMT" } }) : new Response(null, { status: 304 })); }) });
  try {
    expect((await scheduler.check()).results[0]?.status).toBe("ok");
    const before = f.store.allReleases(); expect(before.length).toBeGreaterThan(0);
    const release = before.find((row) => row.isNewer); expect(release).toBeDefined();
    f.db.execute("UPDATE releases SET notified_at = ?", [f.now().toISOString()]);
    f.advance(3600000); expect((await scheduler.check()).results[0]).toMatchObject({ status: "not_modified", releases: 0 });
    expect(f.store.allReleases().map((row) => row.seenAt)).toEqual(before.map((row) => row.seenAt));
    expect(f.store.allReleases().every((row) => row.notifiedAt !== null)).toBe(true);
    const headers = new Headers(requests[1]?.headers); expect(headers.get("If-None-Match")).toBe('"v1"'); expect(headers.has("If-Modified-Since")).toBe(true);
    expect(headers.has("Authorization")).toBe(false); expect(requests.every((init) => init.redirect === "error" && init.signal)).toBe(true);
    expect(f.db.query("SELECT * FROM events WHERE type='release_available' AND delivery='digest'")).toHaveLength(1);
    const released = f.db.query<{ body: string; data: string }>("SELECT body,data FROM events WHERE type='release_available'");
    expect(released.every((row) => row.body.includes("https://github.com/nginx/nginx/tree/release-1.30.8") && !row.data.includes("https:"))).toBe(true);
    expect(f.store.sources()[0]?.consecutiveFailures).toBe(0);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("failure backoff, exactly one failure event at three, recovery, sealed credential header isolation", async () => {
  const f = intelFixture(), bytes = await fixture("github-tags.json"); let fail = true; const headers: Headers[] = [];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: "test-token-never-in-errors", nvdKey: "nvd-secret" }), shipped, packages: () => [], sources: () => [github],
    request: createRequester((_url, init) => { headers.push(new Headers(init?.headers)); return fail ? Promise.reject(new Error("test-token-never-in-errors nvd-secret")) : Promise.resolve(new Response(bytes)); }) });
  try {
    for (let count = 1; count <= 4; count++) {
      const result = await scheduler.check(); expect(result.results[0]?.status).toBe("failed");
      expect(JSON.stringify(result)).not.toContain("test-token-never-in-errors");
      const row = f.store.sources()[0]!; expect(row.consecutiveFailures).toBe(count);
      expect(Date.parse(row.nextCheckAt!) - Date.parse(row.lastCheckedAt!)).toBe([900000, 3600000, 7200000, 14400000][count - 1]!);
    }
    expect(f.db.query("SELECT occurrences FROM events WHERE type='source_failed'")).toEqual([{ occurrences: 1 }]);
    fail = false; await scheduler.check();
    expect(f.db.query("SELECT * FROM events WHERE type='source_recovered'")).toHaveLength(1);
    expect(f.store.sources()[0]?.consecutiveFailures).toBe(0);
    expect(headers.every((row) => row.get("Authorization") === "Bearer test-token-never-in-errors" && !row.has("apiKey"))).toBe(true);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("one unref boot timer, jitter bounds, interval changes at tick and stop cancellation", async () => {
  for (const hours of [1, 6, 24]) for (const random of [0, .5, 1]) {
    expect(interval(hours, 0, random)).toBeGreaterThanOrEqual(hours * 3600000 * .8);
    expect(interval(hours, 0, random)).toBeLessThanOrEqual(hours * 3600000 * 1.2 + .01);
    expect(interval(hours, 10, random)).toBeLessThanOrEqual(86400000 * 1.2 + .01);
  }
  const f = intelFixture(); let calls = 0;
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: createRequester((_url, init) => { calls++; return new Promise((_resolve, reject) => { init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true }); }); }) });
  try {
    scheduler.start(); scheduler.start(); expect(f.timers.size).toBe(1); expect(f.unrefs()).toBe(1);
    expect([...f.timers.values()][0]!.at - f.now().getTime()).toBe(90000);
    f.advance(89999); expect(calls).toBe(0); f.advance(1); expect(scheduler.running).toBe(true);
    await expect(scheduler.check()).rejects.toMatchObject({ status: 409 });
    const start = performance.now(); await scheduler.stop(); expect(performance.now() - start).toBeLessThan(2000);
    expect(f.timers.size).toBe(0); expect(scheduler.running).toBe(false); expect(f.store.sources()[0]?.consecutiveFailures).toBe(0);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("NVD enforces six second request spacing, keys stay on NVD, queries increment only after success", async () => {
  const f = intelFixture(), times: number[] = [], requests: string[] = [], headers: Headers[] = [];
  const definitions = sources(f.now(), null).filter((source) => source.kind === "nvd").slice(0, 2);
  const empty = JSON.stringify({ resultsPerPage: 0, startIndex: 0, totalResults: 0, vulnerabilities: [] });
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: "github-only", nvdKey: null }),
    shipped: () => [...shipped(), { component: "openssl", version: "3.5.9", kind: "image" }], packages: () => [], sources: () => definitions,
    request: createRequester((url, init) => { times.push(f.now().getTime()); requests.push(url); headers.push(new Headers(init?.headers)); return Promise.resolve(new Response(empty)); }) });
  try {
    expect((await scheduler.check()).results.every((row) => row.status === "ok")).toBe(true);
    expect(times[1]! - times[0]!).toBe(6000); f.advance(3600000); await scheduler.check();
    expect(new URL(requests[2]!).searchParams.has("lastModStartDate")).toBe(true);
    for (const source of definitions) f.store.setCache(`source.${source.name}`, {
      ...f.store.cache(`source.${source.name}`, SourceCache), appVersion: "0.0.9",
    });
    await scheduler.check();
    expect(requests.slice(4).every((url) => !new URL(url).searchParams.has("lastModStartDate"))).toBe(true);
    expect(headers.every((header) => !header.has("Authorization") && !header.has("apiKey"))).toBe(true);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("OpenSSL drains twenty unseen records per run even after a 304 index and preserves backlog across restart", async () => {
  const f = intelFixture(), index = await fixture("openssl-index.html"), cv = JSON.parse((await fixture("openssl-cve.json")).toString()) as { cveMetadata: { cveId: string } };
  let passes = 0, details = 0;
  const definition: Source = { name: "openssl.secjson", kind: "openssl_secjson", component: "openssl", url: urls.openssl };
  const make = () => createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped: () => [{ component: "openssl", version: "3.5.6", kind: "image" }], packages: () => [], sources: () => [definition],
    request: createRequester((url, init) => {
      if (url === urls.openssl) {
        passes++;
        return Promise.resolve(new Headers(init?.headers).has("If-None-Match") ? new Response(null, { status: 304 }) : new Response(index, { headers: { etag: "index1" } }));
      }
      details++; const item = structuredClone(cv); item.cveMetadata.cveId = url.split("/").at(-1)!.replace(".json", "").toUpperCase();
      return Promise.resolve(Response.json(item));
    }) });
  let scheduler = make();
  try {
    const first = await scheduler.check(); expect(first.results[0]?.status).toBe("ok"); expect(details).toBe(20);
    await scheduler.stop(); scheduler = make();
    expect((await scheduler.check()).results[0]?.status).toBe("ok"); expect(details).toBe(25);
    expect((await scheduler.check()).results[0]?.status).toBe("not_modified"); expect(details).toBe(25);
    expect(f.store.allAdvisories()).toHaveLength(25);
    f.store.setCache(`source.${definition.name}`, { ...f.store.cache(`source.${definition.name}`, SourceCache), appVersion: "0.0.9" });
    expect((await scheduler.check()).results[0]?.status).toBe("ok"); expect(details).toBe(45);
    expect((await scheduler.check()).results[0]?.status).toBe("ok"); expect(details).toBe(50);
    expect((await scheduler.check()).results[0]?.status).toBe("not_modified"); expect(details).toBe(50);
    expect(passes).toBe(6); expect(f.store.allAdvisories()).toHaveLength(25);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("stored OpenSSL advisories take the published severity after an upgrade and a raised one is reported again", async () => {
  const f = intelFixture(), names = ["cve-2026-9076", "cve-2026-9077"], record = (await fixture("openssl-cve.json")).toString();
  const definition: Source = { name: "openssl.secjson", kind: "openssl_secjson", component: "openssl", url: urls.openssl };
  let ratings = ["unknown", "unknown"];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped: () => [{ component: "openssl", version: "3.5.6", kind: "image" }], packages: () => [], sources: () => [definition],
    request: createRequester((url) => {
      if (url === urls.openssl) return Promise.resolve(new Response(names.map((name) => `<a href="${name}.json">${name}</a>`).join("")));
      const name = url.split("/").at(-1)!.replace(".json", "");
      return Promise.resolve(new Response(record.replace("CVE-2026-9076", name.toUpperCase()).replace('"text": "Low"', `"text": "${ratings[names.indexOf(name)]}"`)));
    }) });
  const stored = () => f.store.allAdvisories().map(({ id, severity, status }) => [id, severity, status]);
  try {
    await scheduler.check(); expect(stored()).toEqual([["CVE-2026-9076", "medium", "open"], ["CVE-2026-9077", "medium", "open"]]);
    ratings = ["High", "Low"]; f.advance(86400000);
    await scheduler.check(); expect(stored().map((row) => row[1])).toEqual(["medium", "medium"]);
    f.store.setCache(`source.${definition.name}`, { ...f.store.cache(`source.${definition.name}`, SourceCache), appVersion: "0.0.9" });
    await scheduler.check(); expect(stored()).toEqual([["CVE-2026-9076", "high", "open"], ["CVE-2026-9077", "low", "open"]]);
    expect(f.db.query("SELECT severity, occurrences FROM events WHERE key LIKE 'advisory:CVE-2026-9076:%' ORDER BY id")).toEqual([{ severity: "medium", occurrences: 1 }, { severity: "high", occurrences: 1 }]);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("scheduler reads changed cadence on the next definitions tick", async () => {
  const f = intelFixture(), bytes = await fixture("github-tags.json");
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: createRequester(() => Promise.resolve(new Response(bytes))) });
  try {
    CheckResultSchema.parse(await scheduler.check());
    f.db.execute("UPDATE settings SET value='1' WHERE key='updates.check_every_hours'"); scheduler.definitions();
    expect(Date.parse(f.store.sources()[0]!.nextCheckAt!) - f.now().getTime()).toBe(3600000);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("hub baseline persists, version changes emit low events and new CVE rules emit high events", async () => {
  const f = intelFixture();
  const rule = "crowdsecurity/vpatch-CVE-2026-12345", old = "crowdsecurity/existing";
  let version = "1.0", added = false;
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped: () => [], packages: () => [],
    sources: () => [{ name: "crowdsec.hub", component: "crowdsec-hub", kind: "crowdsec_hub", url: urls.hub }],
    request: createRequester(() => Promise.resolve(Response.json({ "appsec-rules": { [old]: { version }, ...(added ? { [rule]: { version: "1.0" } } : {}) } }))) });
  try {
    await scheduler.check(); expect(f.db.query("SELECT * FROM events")).toHaveLength(0);
    version = "1.1"; await scheduler.check(); expect(f.db.query("SELECT type,severity FROM events")).toEqual([{ type: "hub_rules_updated", severity: "low" }]);
    added = true; await scheduler.check(); expect(f.db.query("SELECT type,severity FROM events")).toEqual([{ type: "hub_rules_updated", severity: "high" }]);
    await scheduler.check(); expect(f.db.query("SELECT occurrences FROM events")).toEqual([{ occurrences: 2 }]);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test.each([
  [new SourceError("http", { status: 503 }), "HTTP 503 from the source", 1],
  [new SourceError("http", { status: 403, rateLimited: true, retryAfterMs: 900000 }), "GitHub API rate limit exhausted (store a token under Updates → Policy)", 1],
  [new SourceError("timeout"), "Request timed out", 2],
  [new SourceError("network"), "Network or DNS failure", 2],
  [new SourceError("validation"), "Response validation failed", 1],
  [new SourceError("cancelled"), "Check cancelled", 1],
] as const)("classified %j yields %s and %i attempts with one safe warning", async (error, message, attempts) => {
  const f = intelFixture(); let calls = 0;
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: () => { calls++; return Promise.reject(error); } });
  try {
    expect((await scheduler.check()).results[0]).toMatchObject({ status: "failed", error: message });
    expect(f.store.source(github.name)?.lastError).toBe(message); expect(calls).toBe(attempts);
    expect(f.lines.map((line) => JSON.parse(line) as unknown)).toEqual([expect.objectContaining({ level: "warn", msg: "Update source check failed", source: github.name, kind: error.kind,
      ...(error.status ? { status: error.status } : {}) })]);
    expect(f.lines.join("")).not.toContain("https:");
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("parser errors are validation failures without retries, while unexpected local failures have a fixed fallback", async () => {
  const f = intelFixture(); let calls = 0;
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db),
    credentials: () => { if (calls > 1) throw new Error("secret local failure"); return { githubToken: null, nvdKey: null }; },
    shipped, packages: () => [], sources: () => [github], request: createRequester(() => { calls++; return Promise.resolve(Response.json({ secret: "unexpected shape" })); }) });
  try {
    expect((await scheduler.check()).results[0]?.error).toBe("Response validation failed"); expect(calls).toBe(1);
    calls = 2;
    expect((await scheduler.check()).results[0]?.error).toBe("Source request failed"); expect(calls).toBe(2);
    expect(f.lines.join("")).not.toContain("secret");
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("unparseable advisory versions produce one safe info line instead of a silent drop", async () => {
  const f = intelFixture(), source = sources(f.now(), null).find((item) => item.name === "nvd.luajit")!;
  const info = spyOn(f.logger, "info");
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped: () => [{ component: "luajit", version: "v2.1-20261023", kind: "image" }], packages: () => [], sources: () => [source],
    request: createRequester(() => Promise.resolve(Response.json({ startIndex: 0, resultsPerPage: 1, totalResults: 1, vulnerabilities: [{ cve: {
      id: "CVE-2024-25176", published: "2024-02-01T00:00:00Z", descriptions: [{ lang: "en", value: "Safe summary" }],
      configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: `${source.cpe!}:*:*:*:*:*:*:*:*`, versionEndIncluding: "unparseable-secret" }] }] }],
    } }] }))) });
  try {
    expect((await scheduler.check()).results[0]).toMatchObject({ status: "ok", advisories: 0 });
    expect(f.store.allAdvisories()).toHaveLength(0);
    expect(info).toHaveBeenCalledTimes(1);
    expect(info).toHaveBeenCalledWith("Advisory version not comparable", { id: "CVE-2024-25176", component: "luajit" });
    expect(f.lines).toHaveLength(1);
    expect(f.lines.join("")).not.toContain("secret");
  } finally { info.mockRestore(); await scheduler.stop(); f.cleanup(); }
});
test("failure schedule is 15 min, 1 h, then doubles to a 24 h base, with ±20% jitter independent of success cadence", () => {
  for (const hours of [1, 6, 24]) for (const [failures, base] of [[1, 900000], [2, 3600000], [3, 7200000], [4, 14400000], [5, 28800000], [6, 57600000], [7, 86400000], [100, 86400000]]) {
    expect(interval(hours, failures!, .5)).toBe(base!);
    expect(interval(hours, failures!, 0)).toBeCloseTo(base! * .8);
    expect(interval(hours, failures!, 1)).toBeCloseTo(base! * 1.2);
  }
});
test.each([0, .5, 1])("quota schedules the supplied delay plus 0–5 min jitter (%s) without growing failures or raising source_failed", async (random) => {
  const f = intelFixture(), bytes = await fixture("github-tags.json"); let rateLimited = true;
  const scheduler = createScheduler({ ...f, clock: { ...f.clock, random: () => random }, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: createRequester(() => Promise.resolve(rateLimited ? new Response(null, { status: 403, headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(f.now().getTime() / 1000 + 900) } }) : new Response(bytes)), undefined, { now: () => f.now().getTime() }) });
  try {
    scheduler.definitions(); const row = f.store.source(github.name)!;
    f.store.saveSource({ ...row, consecutiveFailures: 2 });
    for (let check = 0; check < 4; check++) {
      await scheduler.check(); const next = f.store.source(github.name)!;
      expect(next).toMatchObject({ lastStatus: "failed", consecutiveFailures: 2 });
      expect(Date.parse(next.nextCheckAt!) - f.now().getTime()).toBe(900000 + random * 300000);
      f.db.execute("UPDATE settings SET value=? WHERE key='updates.check_every_hours'", [String(check + 1)]);
      scheduler.definitions(); expect(f.store.source(github.name)?.nextCheckAt).toBe(next.nextCheckAt);
    }
    expect(f.db.query("SELECT * FROM events WHERE type='source_failed'")).toHaveLength(0);
    rateLimited = false; await scheduler.check(); expect(f.store.source(github.name)?.consecutiveFailures).toBe(0);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("non-GitHub quotas use the generic rate-limit text", async () => {
  const f = intelFixture();
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [],
    sources: () => [{ name: "nginx.advisories", component: "nginx", kind: "nginx_advisories", url: urls.nginx }],
    request: createRequester(() => Promise.resolve(new Response(null, { status: 429, headers: { "retry-after": "120" } }))) });
  try {
    expect((await scheduler.check()).results[0]?.error).toBe("Rate limited by the source");
    expect(f.store.sources()[0]?.consecutiveFailures).toBe(0);
    expect(Date.parse(f.store.sources()[0]!.nextCheckAt!) - f.now().getTime()).toBe(270000);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test.each(["timeout", "network"] as const)("%s retries once after two seconds and a successful retry leaves no failure/warning", async (kind) => {
  const f = intelFixture(), bytes = await fixture("github-tags.json"), times: number[] = [];
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
    request: () => { times.push(f.now().getTime()); return times.length === 1 ? Promise.reject(new SourceError(kind)) : Promise.resolve({ bytes, etag: null, lastModified: null }); } });
  try {
    expect((await scheduler.check()).results[0]?.status).toBe("ok"); expect(times).toHaveLength(2); expect(times[1]! - times[0]!).toBe(2000);
    expect(f.store.sources()[0]?.consecutiveFailures).toBe(0); expect(f.lines).toEqual([]);
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("stop during the retry wait cancels the check without a second request or failure count", async () => {
  const f = intelFixture(); let entered!: () => void, calls = 0;
  const waiting = new Promise<void>((resolve) => { entered = resolve; });
  const scheduler = createScheduler({ ...f, clock: { ...f.clock, sleep: async (delay, signal) => {
    expect(delay).toBe(2000); entered(); await new Promise<void>((_resolve, reject) => { signal.addEventListener("abort", () => reject(new Error("secret abort")), { once: true }); });
  } }, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }), shipped, packages: () => [], sources: () => [github],
  request: () => { calls++; return Promise.reject(new SourceError("network")); } });
  try {
    const result = scheduler.check(); await waiting; await scheduler.stop();
    expect((await result).results[0]).toMatchObject({ status: "skipped", error: "Check cancelled" });
    expect(calls).toBe(1); expect(f.store.sources()[0]?.consecutiveFailures).toBe(0);
    expect(f.lines.join("")).not.toContain("secret abort");
  } finally { await scheduler.stop(); f.cleanup(); }
});
test("stable images discard version and GitHub-flagged prereleases before storage; shipped RCs accept them", async () => {
  const f = intelFixture(), source = githubSources.find((item) => item.component === "bouncer")!;
  let version = "1.2.3";
  const scheduler = createScheduler({ ...f, settings: () => readUpdatesSettings(f.db), credentials: () => ({ githubToken: null, nvdKey: null }),
    shipped: () => [{ component: "bouncer", version, kind: "image" }], packages: () => [], sources: () => [source],
    request: createRequester(() => Promise.resolve(Response.json([
      { tag_name: "v1.2.4-rc1", draft: false, prerelease: false, published_at: null, html_url: "https://github.com/example/release" },
      { tag_name: "v1.2.5", draft: false, prerelease: true, published_at: null, html_url: "https://github.com/example/release" },
      { tag_name: "v1.2.4", draft: false, prerelease: false, published_at: null, html_url: "https://github.com/example/release" },
    ]))) });
  try {
    expect((await scheduler.check()).results[0]).toMatchObject({ status: "ok", releases: 1 });
    expect(f.store.allReleases().map((item) => item.version)).toEqual(["1.2.4"]);
    version = "1.2.3-rc1";
    expect((await scheduler.check()).results[0]).toMatchObject({ status: "ok", releases: 3 });
    expect(f.store.allReleases()).toHaveLength(3);
    expect(f.store.allReleases().every((item) => item.isNewer)).toBe(true);
  } finally { await scheduler.stop(); f.cleanup(); }
});
