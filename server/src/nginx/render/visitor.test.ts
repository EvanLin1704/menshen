import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { renderGeneration } from ".";
import { goldenModels } from "../fixtures";
import { upstreamModel } from "./upstream.fixtures";

const root = new URL("../../../../image/rootfs/usr/share/npc/", import.meta.url);
// eslint-disable-next-line security/detect-non-literal-fs-filename -- Test-owned relative fixture paths under the rootfs only.
const read = (path: string) => readFileSync(new URL(path, root), "utf8");
const kana = /[\p{Script=Hiragana}\p{Script=Katakana}]/u;

test("proxy servers and all custom/asset locations inherit an internal 502/503/504 page without intercepting upstream responses", () => {
  const model = upstreamModel();
  const content = renderGeneration(model).get("http/proxy-7.conf")!;
  expect(content.match(/error_page 502 503 504 \/\.npc-error\/5xx.html;/g)).toHaveLength(2);
  expect(content.match(/location = \/\.npc-error\/5xx.html \{\n\s+internal;/g)).toHaveLength(2);
  expect(content.match(/alias \/usr\/share\/npc\/errors\/5xx.html;/g)).toHaveLength(2);
  expect(content).toContain("default_type text/html;"); expect(content).toContain("charset utf-8;");
  expect(content).toContain('location "/api/"'); expect(content).toContain("expires 30d;");
  expect(content).not.toContain("proxy_intercept_errors");
  expect(content).toMatch(/alias \/usr\/share\/npc\/errors\/5xx.html;[\s\S]*?auth_request off;/);
  const others = goldenModels();
  for (const name of ["redirect-http", "dead-tls", "stream-both", "default-landing"]) {
    expect([...renderGeneration(others.get(name)!).values()].join("")).not.toContain("/.npc-error/");
  }
});

test("visitor HTML shows Traditional Chinese, English and Japanese in this order, with inline styles and no decorative external assets", () => {
  for (const path of ["www/index.html", "errors/5xx.html", "crowdsec/templates/ban.html", "crowdsec/templates/captcha.html"]) {
    const html = read(path);
    expect(html).toContain('<meta charset="utf-8">'); expect(html).toContain("<style>");
    const sections = [...html.matchAll(/<section lang="([^"]+)"><h([12])>([^<]+)<\/h\2><p>([^<]+)<\/p>/g)];
    expect(sections.map((section) => [section[1], section[2]])).toEqual([["zh-Hant-TW", "1"], ["en", "2"], ["ja", "2"]]);
    expect(sections[1]![4]).toMatch(/^[\x20-\x7e]+$/); expect(sections[0]![4]).not.toMatch(kana); expect(sections[2]![4]).toMatch(kana);
    expect(html.match(/<noscript>/g)?.length ?? 0).toBe(path.endsWith("captcha.html") ? 3 : 0);
    expect(/<title>([^<]+)<\/title>/.exec(html)![1]!.split(" · ")).toHaveLength(path === "www/index.html" ? 1 : 3);
    expect(html).not.toMatch(/<link|<img|@import|url\(/i);
    if (!path.endsWith("captcha.html")) expect(html).not.toMatch(/<script|\{\{/);
  }
});

test("captcha preserves exactly the pinned bouncer substitutions and posts the provider response to the current URL", () => {
  const html = read("crowdsec/templates/captcha.html");
  expect(html.match(/\{\{[^}]+\}\}/g)?.sort()).toEqual(["{{captcha_frontend_js}}", "{{captcha_frontend_key}}", "{{captcha_site_key}}"]);
  const substitutions = new Map([["captcha_frontend_js", "https://challenges.cloudflare.com/turnstile/v0/api.js"], ["captcha_frontend_key", "cf-turnstile"], ["captcha_site_key", "1x00000000000000000000AA"]]);
  expect(html).toContain('<button type="submit"><span lang="zh-Hant-TW">繼續</span> / <span lang="en">Continue</span> / <span lang="ja">続ける</span></button>');
  let rendered = html;
  for (const [key, value] of substitutions) rendered = rendered.replaceAll(`{{${key}}}`, value);
  expect(rendered).not.toContain("{{");
  expect(rendered).toContain('class="cf-turnstile" data-sitekey="1x00000000000000000000AA"');
  expect(rendered).toContain('<form id="captcha-form" method="post" action="">');
  expect(rendered).toContain('data-callback="npcCaptchaComplete"');
  expect(rendered).toContain('<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer>');
  let posted = false;
  const script = /<script>([\s\S]*?)<\/script>/.exec(rendered)![1]!;
  const context = { document: { getElementById: (id: string) => { expect(id).toBe("captcha-form"); return { submit() { posted = true; } }; } } };
  runInNewContext(script + "\nnpcCaptchaComplete();", context, { timeout: 1000 });
  expect(posted).toBe(true);
});
