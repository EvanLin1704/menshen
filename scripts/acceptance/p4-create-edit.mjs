import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const OUT = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots/p4`;
mkdirSync(OUT, { recursive: true });
const [domain = "createedit.acceptance.test"] = process.argv.slice(2);
const email = "acceptance@example.test", password = "npc-acceptance-password-123";
const sel = (name) => `#${name}, [formcontrolname=${name}], [name=${name}]`;
const page = await launch({ width: 1366, height: 1000 });
const out = {};
try {
  await page.navigate(BASE + "/login"); await page.sleep(600);
  await page.evaluate("localStorage.setItem('npc.language', 'en')"); await page.navigate(BASE + "/login"); await page.sleep(600);
  await page.fill("input[type=email]", email); await page.fill("input[type=password]", password);
  await page.click("button[type=submit]"); await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(500);
  await page.navigate(BASE + "/hosts/proxy/new"); await page.sleep(1200);
  out.createHeading = await page.text("h2");
  await page.fill("#domain-entry", domain); await page.clickText("Add domain"); await page.sleep(200);
  await page.fill(sel("forwardScheme"), "http"); await page.fill(sel("forwardHost"), "createedit-upstream.acceptance.test"); await page.fill(sel("forwardPort"), "8080");
  await page.click("button[type=submit]");
  await page.waitFor("/^\\/hosts\\/proxy\\/[0-9]+\\/edit$/.test(location.pathname)", { timeout: 20000, interval: 200 }); await page.sleep(800);
  out.afterCreate = { url: await page.url(), heading: await page.text("h2"), title: await page.evaluate("document.title"),
    toast: await page.evaluate("[...document.querySelectorAll('[role=status], [role=alert], app-toast, .toast')].map(e => e.textContent.trim()).filter(Boolean).join(' | ')") };
  out.hostId = Number(/\/hosts\/proxy\/([0-9]+)\/edit/.exec(out.afterCreate.url)?.[1]);
  await page.shot(`${OUT}/create-then-edit.png`);
  await page.click("button[type=submit]"); await page.sleep(2500); out.afterEdit = { url: await page.url() };
  await page.evaluate("localStorage.removeItem('npc.language')"); await page.navigate(BASE + "/hosts/redirection/new"); await page.sleep(1200);
  out.redirectHint = { lang: await page.evaluate("document.documentElement.lang"), small: await page.evaluate("[...document.querySelectorAll('small')].map(e => e.textContent.trim()).find(t => t.includes('CrowdSec'))") };
  await page.shot(`${OUT}/redirect-form-hint-zh.png`);
  out.consoleErrors = page.consoleErrors;
} catch (error) { out.error = error.message; await page.shot(`${OUT}/create-then-edit-fail.png`); }
await page.close();
console.log(JSON.stringify(out, null, 1));
