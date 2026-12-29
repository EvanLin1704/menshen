import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const [base, browser, want, email, password] = process.argv.slice(2);
const OUT = `${process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots`}/first-setup`;
mkdirSync(OUT, { recursive: true });
let failed = false;
const check = (label, got, expected) => { const ok = JSON.stringify(got) === JSON.stringify(expected); failed ||= !ok; console.log(`${ok ? "PASS" : "FAIL"} [${browser}] ${label}: ${JSON.stringify(got)}${ok ? "" : `, want ${JSON.stringify(expected)}`}`); };
const open = async (languages) => {
  const page = await launch({ width: 900, height: 1000 });
  await page.cdp("Network.setUserAgentOverride", { userAgent: await page.evaluate("navigator.userAgent"), acceptLanguage: languages });
  return page;
};
const seen = (page) => page.evaluate("({ path: location.pathname, language: document.querySelector('app-language-switch select')?.value, stored: localStorage.getItem('npc.language') })");
const first = await open(browser);
try {
  await first.navigate(`${base}/`); await first.waitFor("location.pathname === '/setup' && document.querySelector('#setup-email')"); await first.sleep(400);
  check("setup page", await seen(first), { path: "/setup", language: want, stored: null });
  await first.shot(`${OUT}/setup-${want}.png`);
  await first.fill("#setup-email", email); await first.fill("#setup-name", "Acceptance"); await first.fill("#setup-password", password); await first.fill("#setup-confirmation", password);
  await first.click("button[type=submit]"); await first.waitFor("location.pathname !== '/setup'", { timeout: 15000 }); await first.sleep(800);
  check("server language after the setup", await first.evaluate("fetch('/api/v1/settings').then((r) => r.json()).then((s) => s.general.language)"), want);
  check("console errors", first.consoleErrors, []);
} finally { await first.close(); }
const second = await open("de-DE,de");
try {
  await second.navigate(`${base}/login`); await second.waitFor("document.querySelector('#login-email')"); await second.sleep(400);
  check("sign-in page in a German browser", await seen(second), { path: "/login", language: want, stored: null });
  await second.shot(`${OUT}/login-${want}.png`);
} finally { await second.close(); }
process.exit(failed ? 1 : 0);
