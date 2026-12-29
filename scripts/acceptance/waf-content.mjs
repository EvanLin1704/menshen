import { request } from "node:http";
import { writeFileSync } from "node:fs";
import { attacks, evasion, legit, moreLegit } from "./waf-corpus.mjs";

const [address, output] = process.argv.slice(2);
const agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
const send = (site, source, { method = "GET", path, headers = {}, body, ua = agent }) => new Promise((resolve) => {
  const started = performance.now(), data = body === undefined ? null : Buffer.from(body);
  const done = (status) => resolve({ status, ms: Math.round(performance.now() - started) });
  const client = request({ host: address, port: 80, method, path, agent: false, timeout: 15000,
    headers: { host: `${site}.waf.test`, "user-agent": ua, accept: "*/*", "accept-language": "zh-TW,zh;q=0.9", "x-forwarded-for": source, ...headers, ...(data ? { "content-length": data.length } : {}) } },
  (response) => { response.resume(); response.on("end", () => done(response.statusCode)); });
  client.on("upgrade", (response, socket) => { socket.destroy(); done(response.statusCode); });
  client.on("timeout", () => client.destroy()); client.on("error", (error) => done(error.code)); client.end(data);
});
let failed = false;
const check = (label, ok, detail) => { console.log(`${ok ? "PASS" : "FAIL"} ${label}: ${detail}`); if (!ok) failed = true; };

let counter = 0; const rows = [];
for (const [kind, groups] of Object.entries({ legit, moreLegit, attacks, evasion })) for (const items of Object.values(groups)) for (const [name, item] of Object.entries(items)) {
  counter++; rows.push({ kind, name, ...await send("block", `45.50.${counter >> 8}.${counter & 255}`, item) });
}
writeFileSync(output, JSON.stringify(rows, null, 1));
const names = (kind, blocked) => rows.filter((row) => row.kind === kind && (row.status === 403) === blocked).map((row) => row.name);
const slow = rows.filter((row) => row.ms > 850);
check("no request ran into the WAF time limit", slow.length === 0, slow.map((row) => row.name).join(", ") || `slowest ${Math.max(...rows.map((row) => row.ms))} ms`);
check("ordinary requests blocked, at most 15 of 79", names("legit", true).length <= 15, `${names("legit", true).length} (${names("legit", true).join(", ")})`);
check("reports, linked data and large JSON pass", names("moreLegit", true).length === 0, names("moreLegit", true).join(", ") || "all");
check("attacks blocked, at least 27 of 31", names("attacks", true).length >= 27, `${names("attacks", true).length} (not blocked: ${names("attacks", false).join(", ")})`);
const known = ["sqli after 1,100 json fields", "sqli in text/plain", "php file as application/x-php", "php file as text/plain"];
check("evasion attempts blocked except the documented ones", names("evasion", false).every((name) => known.includes(name)), `not blocked: ${names("evasion", false).join(", ")}`);

const injection = (path) => ({ method: "POST", path, headers: { "content-type": "application/x-www-form-urlencoded" }, body: `id=${encodeURIComponent("1' OR '1'='1' -- ")}` });
const article = Object.values(legit["content editing"])[3], cve = ["/.env", "/.git/config"];
const cases = [
  ["the same save 20 times", "block", 20, 1000, () => ({ ...article, path: "/api/posts/7" }), 200],
  ["saves on 5 pages, 4 times each", "block", 20, 1000, (i) => ({ ...article, path: `/api/posts/${i % 5}` }), 200],
  ["search as you type, 20 queries", "block", 20, 1000, (i) => ({ path: `/search?q=${encodeURIComponent("SELECT * FROM orders WHERE id = 1 ORDER BY x".slice(0, 24 + i))}` }), 200],
  ["one CVE rule 10 times", "block", 10, 500, () => ({ path: cve[0] }), 200],
  ["detect, the same save 20 times", "detect", 20, 1000, () => ({ ...article, path: "/api/posts/7" }), 200],
  ["detect, attacks on 20 addresses", "detect", 20, 1000, (i) => injection(`/p${i}`), 200],
  ["detect, two CVE rules", "detect", 2, 500, (i) => ({ path: cve[i] }), 200],
  ["attacks on 20 addresses, fast", "block", 20, 100, (i) => injection(`/p${i}`), 403],
  ["attacks on 14 addresses, one every 2.5 s", "block", 14, 2500, (i) => injection(`/p${i}`), 403],
  ["two CVE rules", "block", 2, 500, (i) => ({ path: cve[i] }), 403],
];
await Promise.all(cases.map(async ([label, site, count, pause, make, want], index) => {
  const source = `47.1.1.${index + 1}`; let blocked = 0, home = 0;
  for (let i = 0; i < count; i++) { if ((await send(site, source, make(i))).status === 403) blocked++; await Bun.sleep(pause); }
  for (let i = 0; i < 15; i++) { home = (await send(site, source, { path: "/" })).status; if (home === 403) break; await Bun.sleep(1000); }
  check(want === 403 ? `bans: ${label}` : `does not ban: ${label}`, home === want, `${blocked} of ${count} blocked, home page afterwards ${home}`);
}).concat((async () => { for (let i = 0; i < 14; i++) await send("captcha", "47.1.2.1", injection(`/p${i}`)); })()));
process.exit(failed ? 1 : 0);
