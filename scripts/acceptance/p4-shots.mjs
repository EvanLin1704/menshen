import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const OUT = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots/p4`;
mkdirSync(OUT, { recursive: true });
const [email = "acceptance@example.test", password = "npc-acceptance-password-123"] = process.argv.slice(2);
const page = await launch({ width: 1366, height: 1100 });
const out = [];
try {
  await page.navigate(BASE + "/login"); await page.sleep(500);
  await page.fill("#login-email", email); await page.fill("#login-password", password); await page.click("button[type=submit]");
  await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(500);
  for (const scheme of ["light", "dark"]) {
    await page.cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
    for (const [path, name] of [["/metrics", "metrics"], ["/metrics?range=1h", "metrics-1h"], ["/dashboard", "dashboard"], ["/settings/backup", "backup"]]) {
      await page.navigate(BASE + path); await page.sleep(2500);
      await page.shot(`${OUT}/${name}-${scheme}.png`);
      out.push({ path, scheme, url: await page.url(), svgs: await page.evaluate("document.querySelectorAll('svg path, svg polyline').length"), errors: page.consoleErrors.length });
    }
  }
  console.log(JSON.stringify(out));
} finally { await page.close(); }
