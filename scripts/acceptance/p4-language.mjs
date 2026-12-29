import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const OUT = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots/zh`;
mkdirSync(OUT, { recursive: true });
const [mode = "check", value = "en"] = process.argv.slice(2);
const email = "acceptance@example.test", password = "npc-acceptance-password-123";
async function session() {
  const page = await launch({ width: 1366, height: 1000 });
  await page.navigate(BASE + "/login"); await page.sleep(600);
  await page.fill("#login-email", email); await page.fill("#login-password", password); await page.click("button[type=submit]");
  await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(800);
  return page;
}
const state = (page) => page.evaluate(`({ lang: document.documentElement.lang, switch: document.querySelector('app-language-switch select')?.value, title: document.title, h: document.querySelector('main h1, main h2')?.textContent?.trim(), stored: (() => { try { return localStorage.getItem('npc.language'); } catch { return 'n/a'; } })() })`);
const page = await session();
try {
  if (mode === "set") {
    await page.navigate(BASE + "/settings"); await page.sleep(1200);
    await page.fill("#general-language", value); await page.click("button.save"); await page.sleep(2500);
    console.log("saved General language", value, "| toast:", JSON.stringify((await page.evaluate("[...document.querySelectorAll('[role=status],[role=alert],.toast')].map(e=>e.textContent.trim()).join(' | ')")).slice(0, 160)), "| now:", JSON.stringify(await state(page)));
  } else {
    await page.navigate(BASE + "/dashboard"); await page.sleep(1200);
    console.log("fresh browser, no stored choice:", JSON.stringify(await state(page)));
    await page.shot(`${OUT}/default-from-server.png`);
    await page.navigate(BASE + "/audit"); await page.sleep(1500);
    const rows = await page.evaluate(`[...document.querySelectorAll('tbody tr')].slice(0,5).map(r=>[...r.cells].slice(1,4).map(c=>c.textContent.trim()).join(' / '))`);
    console.log("audit rows:", JSON.stringify(rows));
    const options = await page.evaluate(`[...document.querySelectorAll('#audit-action option')].slice(0,6).map(o=>o.value+'='+o.textContent.trim())`);
    console.log("action options:", JSON.stringify(options));
    await page.fill("#audit-action", "settings.update"); await page.clickText(await page.evaluate(`document.querySelector('form button[type=submit]').textContent.trim()`)); await page.sleep(1500);
    const filtered = await page.evaluate(`[...document.querySelectorAll('tbody tr')].map(r=>r.cells[2]?.textContent.trim())`);
    console.log("filtered by settings.update:", filtered.length, "rows; distinct:", JSON.stringify([...new Set(filtered.map(t => t.split(':')[0]))]));
    await page.shot(`${OUT}/audit-filtered.png`);
    const other = (await state(page)).lang === "en" ? "zh-TW" : "en";
    await page.fill("app-language-switch select", other); await page.sleep(500);
    await page.navigate(BASE + "/dashboard"); await page.sleep(1200);
    console.log(`after choosing ${other} in the switch and reloading:`, JSON.stringify(await state(page)));
    console.log("console errors:", JSON.stringify(page.consoleErrors));
  }
} finally { await page.close(); }
