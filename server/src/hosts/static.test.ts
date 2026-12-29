import { expect, test } from "bun:test";
import { join, resolve } from "node:path";
import { ApiErrorSchema } from "@npc/shared";
import { createApp } from "../app";
import { createFileSystem } from "../adapters/fs";
import { createLogger } from "../adapters/logger";
import { managedRoots } from "../paths";
import { unsafeSymlinkForTest } from "../testing/fixtures";
import { wiredFixture } from "./testing";

const html = '<!doctype html><html><head><title>npc</title></head><body><app-root ngCspNonce="__NPC_CSP_NONCE__">__NPC_CSP_NONCE__</app-root></body></html>';
test("static routes load before setup; navigation fallback, fresh nonce substitution, immutable assets and security headers", async () => {
  const f = await wiredFixture(html);
  try {
    const nonces = new Set<string>();
    for (const path of ["/", "/setup", "/login", "/hosts/proxy", "/index.html"]) {
      const response = await f.app.request(path);
      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      const policy = response.headers.get("Content-Security-Policy") ?? "";
      const nonce = /style-src 'self' 'nonce-([^']+)'/.exec(policy)?.[1] ?? "";
      expect(Buffer.from(nonce, "base64")).toHaveLength(16);
      nonces.add(nonce);
      expect(policy).toBe(`default-src 'self'; script-src 'self'; style-src 'self' 'nonce-${nonce}'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`);
      expect(await response.text()).toBe(html.replaceAll("__NPC_CSP_NONCE__", nonce));
      for (const [header, value] of [["X-Content-Type-Options", "nosniff"], ["X-Frame-Options", "DENY"],
        ["Referrer-Policy", "strict-origin-when-cross-origin"], ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"]]) expect(response.headers.get(header ?? "")).toBe(value ?? "");
    }
    expect(nonces.size).toBe(5);
    const asset = await f.app.request("/main-ABCD1234.js");
    expect(asset.status).toBe(200); expect(asset.headers.get("Cache-Control")).toBe("public, max-age=31536000, immutable");
    expect(asset.headers.get("Content-Type")).toStartWith("text/javascript");
    expect(await asset.text()).toContain("loaded");
    expect((await f.app.request("/main-ABCD1234.js", { method: "HEAD" })).status).toBe(200);
    expect((await f.app.request("/missing.js")).status).toBe(404);
    expect((await f.app.request("/missing", { headers: { Accept: "application/json" } })).status).toBe(404);
    expect((await f.app.request("/api/v1/missing")).status).toBe(403);
    await f.admin();
    const missing = await f.app.request("/api/v1/missing");
    expect(missing.status).toBe(404); expect(missing.headers.get("Content-Type")).toStartWith("application/json");
    expect(String(ApiErrorSchema.parse(await missing.json()).error.code)).toBe("not_found");
    const outside = join(f.config.dataDir, "private.txt"); f.files.writeText(outside, "private-data");
    unsafeSymlinkForTest(outside, join(f.config.uiDir, "escape.txt"));
    for (const path of ["/..%2fprivate.txt", "/%2e%2e%2fprivate.txt", "/%252e%252e%252fprivate.txt", "/x%5c..%5cprivate.txt", "/%00secret", "/%zz"]) {
      const response = await f.app.request(path); expect(response.status).toBe(400); expect(await response.text()).not.toContain("private-data");
    }
    const symlink = await f.app.request("/escape.txt"); expect(symlink.status).toBe(500); expect(await symlink.text()).not.toContain("private-data");
  } finally { f.cleanup(); }
});

test("the page carries the server language for the sign-in page and follows a change without a restart", async () => {
  const f = await wiredFixture(html.replace("<title>", '<meta name="npc-language" content="zh-TW"><title>'));
  try {
    const served = async () => /<meta name="npc-language" content="([^"]*)">/.exec(await (await f.app.request("/login")).text())?.[1];
    expect(await served()).toBe("zh-TW");
    const admin = await f.admin();
    for (const language of ["ja", "en"]) {
      expect((await admin.request("/settings", "PATCH", { general: { language } })).status).toBe(200);
      expect(await served()).toBe(language);
    }
  } finally { f.cleanup(); }
});

test("missing nonce placeholder allows inline styles and logs exactly once; missing directory retains P0", async () => {
  const f = await wiredFixture("<app-root></app-root>");
  try {
    for (const path of ["/", "/setup"]) expect((await f.app.request(path)).headers.get("Content-Security-Policy")).toContain("style-src 'self' 'unsafe-inline'");
    expect(f.lines.filter((line) => line.includes("UI index has no CSP nonce placeholder"))).toHaveLength(1);
    const absent = join(f.config.runDir, "absent");
    const files = createFileSystem({ ...managedRoots(f.config), readOnlyDirectories: [absent] });
    const app = createApp({ files, uiDir: absent, logger: createLogger("test", () => {}) });
    expect(await (await app.request("/setup")).text()).toContain("The UI arrives with the Angular build");
  } finally { f.cleanup(); }
});

test("test-only production UI directory can be selected explicitly without a runtime source-tree fallback", async () => {
  const uiDir = resolve("ui/dist/npc-ui/browser");
  const files = createFileSystem({ writable: [], readOnlyFiles: [], readOnlyDirectories: [uiDir] });
  if (files.exists(uiDir)) {
    const app = createApp({ uiDir, files, logger: createLogger("test", () => {}) });
    const built = await (await app.request("/login")).text();
    expect(built).toContain("<app-root"); expect(built).toContain('<meta name="npc-language" content="zh-TW">');
  }
});
