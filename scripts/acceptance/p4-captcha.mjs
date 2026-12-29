import { launch } from "./cdp.mjs";
import { mkdirSync } from "node:fs";
const S = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots/p4`;
mkdirSync(S, { recursive: true });
const b = await launch({ extraArgs: ["--host-resolver-rules=MAP acceptance.test 127.0.0.1"] });
await b.cdp("Network.enable");
await b.cdp("Network.setExtraHTTPHeaders", { headers: { "X-Forwarded-For": "198.18.22.9" } });
const posts = [];
b.on("Network.requestWillBeSent", (p) => { if (p.request.method === "POST") posts.push(p.request.url); });
try {
  await b.navigate("http://acceptance.test:18080/");
  console.log("captcha page h1:", await b.text("h1"));
  await b.shot(`${S}/captcha-page.png`);
  await b.waitFor("document.body.innerText.includes('npc-t27-upstream')", { timeout: 30000, interval: 500 });
  console.log("after solve:", JSON.stringify((await b.bodyText()).trim()), "| POSTs:", posts.length, "| url:", await b.url());
} catch (error) {
  console.log("captcha solve FAILED:", error.message, "| body:", JSON.stringify((await b.bodyText()).slice(0, 200)), "| POSTs:", posts.length);
  await b.shot(`${S}/captcha-fail.png`);
}
console.log("console errors:", JSON.stringify(b.consoleErrors).slice(0, 300));
await b.close();
