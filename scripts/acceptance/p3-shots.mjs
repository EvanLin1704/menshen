import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const OUT = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots`;
mkdirSync(OUT, { recursive: true });
const [email = "acceptance@example.test", password = "npc-acceptance-password-123"] = process.argv.slice(2);
const page = await launch({ width: 1366, height: 1000 });
const pages = ["/", "/updates", "/updates/advisories", "/updates/advisories?status=not_affected", "/updates/sources", "/updates/policy", "/notifications/channels", "/notifications/events", "/notifications/delivery", "/notifications/settings"];
const out = [];
try {
  await page.navigate(BASE + "/login"); await page.sleep(500);
  await page.fill("#login-email", email); await page.fill("#login-password", password); await page.click("button[type=submit]");
  await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(500);
  for (const path of pages) {
    await page.navigate(BASE + path); await page.sleep(2500);
    const name = (path === "/" ? "dashboard" : path.slice(1).replace(/[^a-z0-9]+/gi, "-")) + ".png";
    await page.shot(`${OUT}/${name}`);
    const text = await page.bodyText();
    out.push({ path, rows: (text.match(/\n/g) ?? []).length, head: text.replace(/\s+/g, " ").slice(0, 160), errors: page.consoleErrors.length });
  }
  console.log(JSON.stringify(out, null, 1));
} finally { await page.close(); }
