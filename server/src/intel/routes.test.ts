import { expect, test } from "bun:test";
import { AdvisoryPageSchema, AdvisorySchema, CheckResultSchema, IntelSourcesSchema, InventorySchema, ReleasePageSchema, SessionInfoSchema, z } from "@npc/shared";
import { securityFixture } from "../security/testing";
import { fixture } from "./testing";
import { urls } from "./sources";
test("wired Alpine check returns package revisions and the new source kind through the updates API without listening", async () => {
  const index = await fixture("alpine-main-x86_64.synthetic.tar.gz");
  const f = await securityFixture((url) => {
    if (url === "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz") return Promise.resolve(new Response(index));
    throw new Error("Unexpected fake URL");
  });
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"libgcc","version":"15.2.0-r5"},{"component":"libstdcxx","version":"15.2.0-r5"}]');
    const admin = await f.admin();
    const checked = await admin.request("/updates/check", "POST", { source: "alpine.main.x86_64" });
    expect(checked.status).toBe(200);
    expect(CheckResultSchema.parse(await checked.json()).results).toEqual([
      { name: "alpine.main.x86_64", status: "ok", releases: 2, advisories: 0, error: null },
    ]);
    const sourceRows = IntelSourcesSchema.parse(await (await admin.request("/updates/sources")).json()).items;
    expect(sourceRows.find((row) => row.name === "alpine.main.x86_64")).toMatchObject({ kind: "alpine_apkindex", lastStatus: "ok" });
    expect(sourceRows.some((row) => row.name === "alpine.main.aarch64" || row.name === "github.libgcc")).toBe(false);
    const rows = InventorySchema.parse(await (await admin.request("/updates/inventory")).json()).items;
    for (const component of ["libgcc", "libstdcxx"]) expect(rows.find((row) => row.component === component)).toMatchObject({
      version: "15.2.0-r5", latestVersion: "15.2.0-r6", newer: true, sources: ["alpine_apkindex", "osv"],
    });
  } finally { f.cleanup(); }
});
test("wired updates inventory, sources, release pagination, check-now and advisory ignore/un-ignore audit", async () => {
  const github = (await fixture("github-tags.json")).toString().replaceAll("release-1.31.", "release-1.30."), nginx = await fixture("nginx.html");
  const f = await securityFixture((url) => {
    if (url === urls.nginx) return Promise.resolve(new Response(nginx));
    if (url.startsWith("https://api.github.com/repos/nginx/nginx/tags")) return Promise.resolve(new Response(github, { headers: { etag: "nginx-tags" } }));
    throw new Error("Unexpected fake URL");
  });
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"nginx","version":"1.30.5"}]');
    const admin = await f.admin();
    expect(InventorySchema.parse(await (await admin.request("/updates/inventory")).json()).items.some((row) => row.component === "nginx")).toBe(true);
    expect(IntelSourcesSchema.parse(await (await admin.request("/updates/sources")).json()).running).toBe(false);
    for (const source of ["github.nginx", "nginx.advisories"]) {
      const response = await admin.request("/updates/check", "POST", { source }); expect(response.status).toBe(200);
      expect(CheckResultSchema.parse(await response.json()).results[0]?.status).toBe("ok");
    }
    const page = ReleasePageSchema.parse(await (await admin.request("/updates/releases?component=nginx&newerOnly=true&perPage=1")).json());
    expect(page.total).toBeGreaterThan(0); expect(page.items).toHaveLength(1); expect(page.items[0]?.notifiedAt).toBeNull();
    const open = AdvisoryPageSchema.parse(await (await admin.request("/updates/advisories?component=nginx&status=open")).json());
    const id = open.items[0]!.id;
    const ignored = await admin.request(`/updates/advisories/${id}`, "PATCH", { status: "ignored", note: "Accepted until maintenance", ignoredUntil: "2026-10-31T00:00:00Z" });
    expect(ignored.status).toBe(200); expect(AdvisorySchema.parse(await ignored.json()).status).toBe("ignored");
    await admin.request("/updates/check", "POST", { source: "nginx.advisories" }); expect(f.areas.intel.store.advisory(id)?.status).toBe("ignored");
    const reopened = AdvisorySchema.parse(await (await admin.request(`/updates/advisories/${id}`, "PATCH", { status: "open" })).json());
    expect(reopened.status).toBe("open"); expect(reopened.ignoredUntil).toBeNull(); expect(reopened.note).toBe("Accepted until maintenance");
    await admin.request(`/updates/advisories/${id}`, "PATCH", { status: "ignored", ignoredUntil: "2026-10-30T12:00:01Z" }); f.advance(2000);
    const expired = AdvisoryPageSchema.parse(await (await admin.request("/updates/advisories?status=open")).json()); expect(expired.items.some((row) => row.id === id)).toBe(true);
    const actions = f.db.query<{ action: string }>("SELECT action FROM audit_log WHERE action LIKE 'updates.%'").map((row) => row.action);
    expect(actions.filter((action) => action === "updates.check")).toHaveLength(3);
    expect(actions.filter((action) => action === "updates.advisory.update")).toHaveLength(3);
    expect(f.db.query("SELECT * FROM events WHERE type='advisory'").length).toBeGreaterThan(0);
    f.db.execute("CREATE TRIGGER reject_intel_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'private diagnostics'); END");
    const before = f.areas.intel.store.advisory(id);
    expect((await admin.request(`/updates/advisories/${id}`, "PATCH", { status: "ignored" })).status).toBe(500);
    expect(f.areas.intel.store.advisory(id)).toEqual(before);
  } finally { f.cleanup(); }
});
test("wired roles, CSRF/scopes, 422 strict validation, 400 malformed JSON and 404 IDs/sources", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    for (const role of ["viewer", "operator"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    for (const role of ["viewer", "operator"]) {
      const user = await f.identity(`${role}@example.test`);
      for (const path of ["inventory", "releases", "advisories", "sources"]) expect((await user.request(`/updates/${path}`)).status).toBe(200);
      expect((await user.request("/updates/check", "POST", {})).status).toBe(403);
      expect((await user.request("/updates/advisories/CVE-2026-12345", "PATCH", { status: "ignored" })).status).toBe(403);
    }
    for (const path of ["inventory", "releases", "advisories", "sources"]) expect((await f.raw(`/updates/${path}`)).status).toBe(401);
    for (const path of ["/updates/inventory?x=1", "/updates/sources?x=1", "/updates/releases?component=nginx&component=bun", "/updates/releases?x=1", "/updates/advisories?status=bad"]) expect((await admin.request(path)).status).toBe(422);
    for (const body of [{ status: "fixed_in_image" }, { status: "not_affected" }, {}, { unknown: "secret" }, { ignored_until: null }]) expect((await admin.request("/updates/advisories/CVE-2026-12345", "PATCH", body)).status).toBe(422);
    expect((await admin.request("/updates/advisories/not-an-id", "PATCH", { status: "ignored" })).status).toBe(422);
    expect((await admin.request("/updates/advisories/CVE-2026-12345", "PATCH", { status: "ignored" })).status).toBe(404);
    expect((await admin.request("/updates/check", "POST", { source: "missing" })).status).toBe(404);
    expect((await admin.request("/updates/check", "POST", { unknown: true })).status).toBe(422);
    const login = await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "test-password-123456" });
    const cookie = login.headers.get("Set-Cookie")!.split(";")[0]!;
    const session = z.object({ session: SessionInfoSchema }).parse(await login.json()).session;
    expect((await f.raw("/updates/check", "POST", {}, { Cookie: cookie })).status).toBe(403);
    expect((await f.app.request("/api/v1/updates/check", { method: "POST", headers: { Cookie: cookie, "X-CSRF-Token": session.csrfToken, "Content-Type": "application/json" }, body: "{" })).status).toBe(400);
    const tokenResponse = await f.raw("/api-tokens", "POST", { name: "Intel read only", scopes: ["read"], expiresAt: "2026-11-01T00:00:00Z" }, { Cookie: cookie, "X-CSRF-Token": session.csrfToken });
    const token = z.object({ token: z.string() }).parse(await tokenResponse.json()).token;
    expect((await f.raw("/updates/sources", "GET", undefined, { Authorization: `Bearer ${token}` })).status).toBe(200);
    expect((await f.raw("/updates/check", "POST", {}, { Authorization: `Bearer ${token}` })).status).toBe(403);
  } finally { f.cleanup(); }
});
test("wired scheduled/manual check lock returns 409 and source failures are 200 result rows without secrets", async () => {
  let entered!: () => void, release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  const started = new Promise<void>((resolve) => { entered = resolve; });
  const f = await securityFixture(async () => { entered(); await pending; throw new Error("secret-from-upstream"); });
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"nginx","version":"1.30.6"}]'); const admin = await f.admin();
    const running = f.areas.intel.scheduler.check("github.nginx"); await started;
    expect((await admin.request("/updates/check", "POST", { source: "nginx.advisories" })).status).toBe(409);
    expect(IntelSourcesSchema.parse(await (await admin.request("/updates/sources")).json()).running).toBe(true);
    release(); await running;
    const response = await admin.request("/updates/check", "POST", { source: "github.nginx" });
    expect(response.status).toBe(200); expect(CheckResultSchema.parse(await response.json()).results[0]?.status).toBe("failed");
    expect(JSON.stringify(f.areas.intel.store.sources())).not.toContain("secret-from-upstream");
    expect(f.lines.join("\n")).not.toContain("secret-from-upstream");
  } finally { release(); f.cleanup(); }
});
test("wired settings credentials are sealed and used only by the matching fixed source", async () => {
  const seen: { url: string; headers: Headers }[] = [], github = await fixture("github-tags.json");
  const f = await securityFixture((url, init) => {
    seen.push({ url, headers: new Headers(init?.headers) });
    if (url.startsWith("https://api.github.com/")) return Promise.resolve(new Response(github));
    if (url.startsWith(urls.nvd)) return Promise.resolve(Response.json({ startIndex: 0, resultsPerPage: 0, totalResults: 0, vulnerabilities: [] }));
    throw new Error("Network forbidden");
  });
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"nginx","version":"1.30.6"}]'); const admin = await f.admin();
    const token = "github-token-for-offline-test-1234", key = "nvd-key-for-offline-test-1234";
    expect((await admin.request("/settings", "PATCH", { updates: { githubTokenValue: token, nvdApiKeyValue: key } })).status).toBe(200);
    for (const source of ["github.nginx", "nvd.nginx"]) expect(CheckResultSchema.parse(await (await admin.request("/updates/check", "POST", { source })).json()).results[0]?.status).toBe("ok");
    expect(seen[0]?.headers.get("Authorization")).toBe(`Bearer ${token}`); expect(seen[0]?.headers.has("apiKey")).toBe(false);
    expect(seen[1]?.headers.get("apiKey")).toBe(key); expect(seen[1]?.headers.has("Authorization")).toBe(false);
    const persisted = JSON.stringify(f.db.query("SELECT value FROM settings WHERE key IN ('updates.github_token_enc','updates.nvd_api_key_enc')"));
    const exposed = JSON.stringify(await (await admin.request("/updates/sources")).json()) + JSON.stringify(f.db.query("SELECT diff FROM audit_log")) + f.lines.join("\n");
    for (const secret of [token, key]) { expect(persisted).not.toContain(secret); expect(exposed).not.toContain(secret); }
  } finally { f.cleanup(); }
});
test("LuaJIT NVD findings remain visible as not_affected, keep notes and never emit advisory events or add open counts", async () => {
  const ids = ["CVE-2024-25176", "CVE-2024-25177", "CVE-2024-25178"];
  const cpe = "cpe:2.3:a:luajit:luajit";
  const f = await securityFixture(() => Promise.resolve(Response.json({ startIndex: 0, resultsPerPage: 3, totalResults: 3,
    vulnerabilities: ids.map((id) => ({ cve: { id, published: "2024-02-01T00:00:00Z", descriptions: [{ lang: "en", value: "LuaJIT range regression" }],
      configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: `${cpe}:*:*:*:*:*:*:*:*`, versionEndIncluding: "2.1.0" }] }] }] } })) })));
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"luajit","version":"v2.1-20261023"}]');
    const admin = await f.admin();
    const checked = CheckResultSchema.parse(await (await admin.request("/updates/check", "POST", { source: "nvd.luajit" })).json());
    expect(checked.results[0]).toMatchObject({ status: "ok", advisories: 3 });
    const page = AdvisoryPageSchema.parse(await (await admin.request("/updates/advisories?status=not_affected")).json());
    expect(page.items.map((item) => item.id)).toEqual(ids); expect(page.total).toBe(3);
    expect((await admin.request(`/updates/advisories/${ids[0]!}`, "PATCH", { note: "Verified snapshot" })).status).toBe(200);
    const inventory = InventorySchema.parse(await (await admin.request("/updates/inventory")).json());
    expect(inventory.items.find((item) => item.component === "luajit")?.advisories).toEqual({ critical: 0, high: 0, medium: 0, low: 0 });
    expect(f.db.query("SELECT * FROM events WHERE type='advisory'")).toHaveLength(0);
    expect(f.areas.intel.store.advisory(ids[0]!)).toMatchObject({ status: "not_affected", note: "Verified snapshot" });
  } finally { f.cleanup(); }
});
