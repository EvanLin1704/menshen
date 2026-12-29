import { launch } from "./cdp.mjs";
import { mkdirSync, writeFileSync } from "node:fs";
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const [language = "zh-TW", schemes = "light", email = "acceptance@example.test", password = "npc-acceptance-password-123"] = process.argv.slice(2);
const tags = { "zh-TW": "zh-Hant-TW", en: "en", ja: "ja" };
if (!Object.hasOwn(tags, language)) throw new Error("usage: language-walk.mjs <zh-TW|en|ja> [light|dark|light,dark] [email] [password]");
const OUT = `${process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots`}/${language}`;
mkdirSync(OUT, { recursive: true });
const KEEP = new Set(`npc menshen nginx proxy control crowdsec waf appsec geoip geolite dbip db-ip lite acme http https dns tls ssl sni ip ips ipv ipv4 ipv6 api cve
cvss osv nvd ghsa github telegram smtp email e-mail totp passkey passkeys webauthn cloudflare turnstile captcha cidr udp tcp quic hsts csp lua bun
alpine musl libgcc libstdcxx tzdata ca-certificates openssl pcre zlib lego cscli lapi capi hub json csv yaml pem key crt pfx url uri utc gmt cpu
ram ms kb mb gb tb kib mib gib rsa ec ecdsa ec256 ec384 rsa2048 rsa4096 www localhost healthz jndi sql xss rce lfi rfi php java mtls oidc sso npm docker compose
suricata mcp claude code codex cli bouncer websocket modsecurity owasp crs english let's encrypt letsencrypt zerossl buypass google digicert sectigo`.split(/\s+/));
const pages = ["/dashboard", "/metrics", "/logs", "/ai-assistant", "/hosts/proxy", "/hosts/proxy/new", "/hosts/redirection", "/hosts/redirection/new",
  "/hosts/404", "/hosts/404/new", "/hosts/streams", "/hosts/streams/new", "/access-lists", "/access-lists/new", "/certificates",
  "/certificates/request", "/certificates/dns-credentials", "/blocklist", "/allowlist", "/alerts", ...["waf", "waf/protection", "ips", "crowdsec", "visitor-ip", "admin"].map((p) => `/security/${p}`),
  ...["inventory", "releases", "advisories", "sources", "policy"].map((p) => `/updates/${p}`),
  ...["channels", "events", "delivery", "settings"].map((p) => `/notifications/${p}`), "/users", "/audit", "/account", "/settings", "/settings/backup"];
const page = await launch({ width: 1366, height: 1000 });
const scan = `(() => {
  const text = [document.querySelector('dialog[open]')?.innerText, document.querySelector('main')?.innerText ?? document.body.innerText, document.querySelector('nav')?.innerText].filter(Boolean).join('\\n');
  const words = {}; for (const m of text.matchAll(/[A-Za-z][A-Za-z'’-]{2,}/g)) words[m[0]] = (words[m[0]] ?? 0) + 1;
  const foreign = [...new Set(text.split('\\n').filter(line => ${language === "en" ? "/[\\u3040-\\u30ff\\u4e00-\\u9fff]/" : language === "ja" ? "/[憑證轉啟檔驗錄擇覽應讀寫總數據佇這們嗎將]/" : "/[\\u3040-\\u30ff]/"}.test(line) && !/^(繁體中文|English|日本語|\\s)+$/.test(line)))].slice(0, 6);
  const clipped = [...document.querySelectorAll('button, nav a, th, label, h1, h2, h3, legend, .badge, .tab, [role=tab], summary')].filter(e => e.offsetParent && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflowX !== 'visible').map(e => e.textContent.trim().slice(0, 40)).slice(0, 8);
  const wrapped = [...document.querySelectorAll('button, nav a, .badge, [role=tab]')].filter(e => { if (!e.offsetParent || !e.textContent.trim()) return false; const r = document.createRange(); r.selectNodeContents(e); const tops = new Set([...r.getClientRects()].filter(b => b.width > 6 && b.height > 9).map(b => Math.round(b.top / 12))); return tops.size > 2; }).map(e => e.textContent.trim().slice(0, 40)).slice(0, 8);
  return { lang: document.documentElement.lang, title: document.title, words, foreign, clipped, wrapped, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
})()`;
const report = [];
try {
  await page.navigate(BASE + "/login"); await page.sleep(800);
  await page.fill("app-language-switch select", language); await page.sleep(400);
  report.push({ path: "/login", ...(await page.evaluate(scan)), errors: [...page.consoleErrors] }); await page.shot(`${OUT}/login-light.png`);
  await page.fill("#login-email", email); await page.fill("#login-password", password); await page.click("button[type=submit]");
  await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(500);
  for (const scheme of schemes.split(",")) {
    await page.cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
    for (const path of pages) {
      const before = page.consoleErrors.length;
      await page.navigate(BASE + path); await page.sleep(1000);
      await page.shot(`${OUT}/${path.replace(/^\//, "").replace(/\//g, "_")}-${scheme}.png`);
      report.push({ path, scheme, ...(await page.evaluate(scan)), errors: page.consoleErrors.slice(before) });
    }
  }
} finally {
  writeFileSync(`${OUT}/report.json`, JSON.stringify(report, null, 1));
  let problems = 0;
  for (const r of report) {
    const left = language === "en" ? [] : Object.entries(r.words).filter(([w]) => !KEEP.has(w.toLowerCase())).map(([w, n]) => n > 1 ? `${w}×${n}` : w);
    const bad = [r.lang !== tags[language] && `lang=${r.lang}`, r.overflow > 0 && `overflow=${r.overflow}`, r.errors.length && `errors=${JSON.stringify(r.errors).slice(0, 200)}`,
      r.foreign.length && `other language: ${JSON.stringify(r.foreign)}`, r.clipped.length && `clipped: ${JSON.stringify(r.clipped)}`, r.wrapped.length && `wrapped: ${JSON.stringify(r.wrapped)}`].filter(Boolean);
    if (bad.length) problems++;
    console.log(`${bad.length ? "LOOK" : "ok  "} ${r.path} ${r.scheme ?? ""} ${JSON.stringify(r.title)}${bad.length ? `\n   ${bad.join("\n   ")}` : ""}${left.length ? `\n   latin: ${left.join(" ").slice(0, 400)}` : ""}`);
  }
  console.log(`${language}: ${report.length} pages, ${problems} to look at, screenshots in ${OUT}`);
  await page.close();
}
