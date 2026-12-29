import { launch } from "./cdp.mjs";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
const SHOTS = process.env.SHOTS ?? `${process.env.NPC_ACCEPTANCE_DIR ?? `${process.env.HOME}/.cache/npc-acceptance`}/shots`;
mkdirSync(SHOTS, { recursive: true });
const BASE = process.env.NPC_BASE ?? "http://127.0.0.1:18081";
const EMAIL = process.env.NPC_EMAIL ?? "acceptance@example.test", PASSWORD = process.env.NPC_PASSWORD ?? "npc-acceptance-password-123";
const [step, ...args] = process.argv.slice(2);
const extraArgs = process.env.NPC_CHROME_ARGS ? process.env.NPC_CHROME_ARGS.split("|") : [];
const page = await launch({ extraArgs });
const out = { step, args, ok: false };
const text = () => page.bodyText();
const waitText = (needle, timeout = 15000) => page.waitFor(`document.body.innerText.includes(${JSON.stringify(needle)})`, { timeout });
const alerts = () => page.evaluate("[...document.querySelectorAll('[role=alert]')].map((e) => e.innerText.trim()).filter(Boolean)");
const shot = (name) => page.shot(`${SHOTS}/${step}-${name}.png`);
async function login(email = EMAIL, password = PASSWORD) {
  await page.navigate(BASE + "/login"); await page.sleep(500);
  await page.fill("app-language-switch select", "en"); await page.sleep(300);
  await page.fill("#login-email", email); await page.fill("#login-password", password); await page.click("button[type=submit]");
  await page.waitFor("location.pathname !== '/login'", { timeout: 15000 }); await page.sleep(400);
}
const APPLY_TEXT = "[...document.querySelectorAll('app-apply-result')].map((e) => e.innerText.trim()).filter((t) => /applied|unchanged|rolled_back|failed/.test(t)).pop()";
async function waitApply(timeout = 90000) {
  await page.waitFor(`${APPLY_TEXT} || document.querySelector('[role=alert]')`, { timeout });
  const result = await page.evaluate(`${APPLY_TEXT} ?? ''`); const errors = await alerts();
  if (errors.length) throw new Error("alert: " + errors.join(" | ")); if (!/applied|unchanged/.test(result)) throw new Error("apply: " + result);
  return result.replace(/\s+/g, " ").slice(0, 200);
}
const APPLY_ALL = "[...document.querySelectorAll('app-apply-result')].map((e) => e.innerText.trim())";
async function submitAndWait(find, timeout = 90000) {
  const button = find.startsWith("text:")
    ? `[...document.querySelectorAll('button')].find((b) => b.textContent.trim().startsWith(${JSON.stringify(find.slice(5))}))`
    : `document.querySelector(${JSON.stringify(find)})`;
  const outcome = await page.evaluate(`(async () => {
    const button = ${button}; if (!button) return { error: "no button " + ${JSON.stringify(find)} };
    const before = JSON.stringify(${APPLY_ALL}); const label = button.textContent; const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    button.click(); const t0 = Date.now(); let sawBusy = false; let changedAt = 0;
    while (Date.now() - t0 < ${timeout}) {
      if (button.disabled) sawBusy = true;
      const changed = JSON.stringify(${APPLY_ALL}) !== before; const alert = !!document.querySelector('[role=alert]');
      // Forms that reset after success leave their submit button disabled (invalid form), so a changed result also
      // counts once the request's busy phase was seen or 1.5 s have passed since the change.
      if (changed && !changedAt) changedAt = Date.now();
      if (alert || (changed && (!button.disabled || sawBusy || button.textContent !== label || Date.now() - changedAt > 1500)) || (sawBusy && !button.disabled)) return { sawBusy, changed, alert };
      await wait(sawBusy ? 50 : 5);
    }
    return { error: "timeout waiting for the outcome of " + ${JSON.stringify(find)} };
  })()`);
  if (outcome.error) throw new Error(outcome.error);
  const result = await page.evaluate(`${APPLY_TEXT} ?? ''`); const errors = await alerts();
  if (errors.length) throw new Error("alert: " + errors.join(" | ")); if (!/applied|unchanged/.test(result)) throw new Error("apply: " + result);
  return result.replace(/\s+/g, " ").slice(0, 200);
}
async function selectByText(selector, match) {
  const ok = await page.evaluate(`(() => { const s = document.querySelector(${JSON.stringify(selector)}); if (!s) return false; const o = [...s.options].find((o) => o.textContent.trim().includes(${JSON.stringify(match)})); if (!o) return false;
    s.value = o.value; s.dispatchEvent(new Event('input', { bubbles: true })); s.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  if (!ok) throw new Error(`no option ${match} in ${selector}`);
}
async function setMulti(selector, values) {
  const ok = await page.evaluate(`(() => { const s = document.querySelector(${JSON.stringify(selector)}); if (!s) return false; const want = new Set(${JSON.stringify(values)});
    for (const o of s.options) o.selected = want.has(o.textContent.trim()); s.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
  if (!ok) throw new Error(`no multi-select ${selector}`);
}
async function api(path, method = "GET", body) {
  return page.evaluate(`(async () => { const s = await (await fetch("/api/v1/session", { credentials: "same-origin" })).json();
    const r = await fetch("/api/v1" + ${JSON.stringify(path)}, { method: ${JSON.stringify(method)}, credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": s.csrfToken }, ${body === undefined ? "" : `body: ${JSON.stringify(JSON.stringify(body))},`} });
    const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch {} return { status: r.status, body: j ?? t.slice(0, 300) }; })()`);
}
try {
  const pages = ["blocklist", "allowlist", "alerts", ...["waf", "waf/protection", "ips", "crowdsec", "visitor-ip", "admin"].map((name) => `security/${name}`)];
  if (step === "pages") {
    await login(); out.pages = {};
    for (const name of pages) {
      await page.navigate(`${BASE}/${name}`); await page.sleep(1800);
      const errors = await alerts(); await shot(name.replaceAll("/", "-"));
      out.pages[name] = { path: await page.evaluate("location.pathname"), errors, text: (await text()).replace(/\s+/g, " ").slice(0, 260) };
      if (errors.length) throw new Error(`${name}: ${errors.join(" | ")}`);
    }
    await page.navigate(BASE + "/"); await page.sleep(1800); await shot("dashboard");
    const dash = await text(); out.dashboard = dash.replace(/\s+/g, " ").slice(0, 400);
    if (!/Security/.test(dash)) throw new Error("dashboard has no security card");
  }
  if (step === "captcha-keys") {
    await login(); await page.navigate(BASE + "/security/waf"); await waitText("Captcha");
    await page.check("[formcontrolname=captchaEnabled]", true); await page.sleep(200);
    await page.fill("[formcontrolname=siteKey]", "1x00000000000000000000AA"); await page.fill("#captcha-secret", "1x0000000000000000000000000000000AA");
    out.apply = await submitAndWait("text:Save settings"); await shot("saved");
    const settings = await api("/settings"); out.siteKey = settings.body?.security?.captcha?.siteKey ?? null;
    if (JSON.stringify(settings.body).includes("1x0000000000000000000000000000000AA")) throw new Error("secret echoed in GET /settings");
    if (out.siteKey !== "1x00000000000000000000AA") throw new Error("site key not stored");
  }
  if (step === "host-security") {
    const [id, mods] = args; const m = JSON.parse(mods);
    await login(); await page.navigate(`${BASE}/hosts/proxy/${id}/edit`); await page.waitFor("document.querySelector('#waf-mode')", { timeout: 15000 }); await page.sleep(400);
    if (m.wafMode) await page.fill("#waf-mode", m.wafMode);
    if (m.wafRemediation) await page.fill("#waf-remediation", m.wafRemediation);
    if (m.rateLimitPreset) await page.fill("#rate-limit", m.rateLimitPreset);
    if (m.headerPreset) await page.fill("#header-preset", m.headerPreset);
    if (m.customCsp !== undefined) await page.fill("#custom-csp", m.customCsp);
    if (m.geoMode) await page.fill("#geo-mode", m.geoMode);
    if (m.geoCountries) await setMulti("#geo-countries", m.geoCountries);
    await page.sleep(300); out.warning = await page.evaluate("document.querySelector('.warning')?.innerText ?? ''"); await shot("form");
    out.submitDisabled = await page.evaluate("document.querySelector('button[type=submit]').disabled");
    if (out.submitDisabled) throw new Error("submit disabled: " + out.warning + " " + (await page.evaluate("document.querySelector('app-form-errors')?.innerText ?? ''")));
    out.apply = await submitAndWait("text:Save host"); await shot("saved");
    const host = await api(`/proxy-hosts/${id}`); out.stored = Object.fromEntries(Object.keys(m).map((k) => [k, host.body[k]]));
  }
  if (step === "exclude-from-alert") {
    const [id] = args; await login(); await page.navigate(BASE + "/alerts"); await page.sleep(2500); await shot("list");
    out.rows = await page.evaluate("document.querySelectorAll('tbody tr').length");
    await page.evaluate("document.querySelectorAll('details').forEach((d) => d.open = true)"); await page.sleep(300);
    out.matched = await page.evaluate("[...document.querySelectorAll('details li code')].map((e) => e.innerText).slice(0, 12)");
    const hostSelects = await page.evaluate("[...document.querySelectorAll('select[id^=alert-host-]')].map((s) => s.id)");
    out.candidates = []; let done = false;
    for (const selectId of hostSelects) {
      await page.evaluate(`(() => { const s = document.getElementById(${JSON.stringify(selectId)}); s.value = ${JSON.stringify(String(id))}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`); await page.sleep(300);
      const buttons = await page.evaluate(`[...document.querySelectorAll('button')].filter((b) => b.textContent.trim().startsWith('Exclude this rule') && !b.disabled).length`);
      out.candidates.push({ selectId, buttons });
      if (buttons) { out.apply = await submitAndWait("text:Exclude this rule"); await shot("excluded"); done = true; break; }
    }
    out.excluded = done; const list = await api(`/proxy-hosts/${id}/waf-exclusions`); out.exclusions = list.body;
    if (!done) out.note = "no alert row offered a contract-valid rule name to exclude";
  }
  if (step === "path-exclusion") {
    const [id, path] = args; await login(); await page.navigate(`${BASE}/hosts/proxy/${id}/edit`); await page.waitFor("document.querySelector('#exclusion-kind')", { timeout: 15000 });
    await page.fill("#exclusion-kind", "path"); await page.sleep(200); await page.fill("#exclusion-value", path); await page.fill("#exclusion-note", "T2.7 walk");
    out.apply = await submitAndWait("form:has(#exclusion-value) button[type=submit]"); await shot("added");
    out.exclusions = (await api(`/proxy-hosts/${id}/waf-exclusions`)).body;
  }
  if (step === "delete-exclusions") {
    const [id] = args; await login(); await page.navigate(`${BASE}/hosts/proxy/${id}/edit`); await page.waitFor("document.querySelector('app-waf-exclusions')", { timeout: 15000 }); await page.sleep(1500);
    const COUNT = "[...document.querySelectorAll('button')].filter((b) => b.textContent.trim() === 'Delete exclusion').length";
    let deleted = 0;
    for (let i = 0; i < 10; i++) {
      const before = await page.evaluate(COUNT); if (!before) break;
      await page.clickText("Delete exclusion"); await page.waitFor(`${COUNT} < ${before} || document.querySelector('[role=alert]')`, { timeout: 90000 });
      const errors = await alerts(); if (errors.length) throw new Error("alert: " + errors.join(" | ")); deleted++; await page.sleep(300);
    }
    out.deleted = deleted; out.dialogs = page.dialogs; out.apply = await page.evaluate(`${APPLY_TEXT} ?? ''`); await waitText("No WAF exclusions."); await shot("empty");
  }
  if (step === "decision") {
    const [ip] = args; await login(); await page.navigate(BASE + "/blocklist"); await waitText("Each address is listed once");
    await page.clickText("Add to blocklist"); await page.waitFor("document.querySelector('#new-decision-value')"); await page.sleep(200);
    await page.fill("#new-decision-value", ip); await page.fill("app-dialog [formcontrolname=duration]", "2m"); await page.fill("app-dialog [formcontrolname=reason]", "T2.7 walk");
    await page.click("app-dialog button[form=decision-form]"); await waitText("Added to the blocklist.", 30000); await shot("added");
    out.listed = (await text()).includes(ip); if (!out.listed) throw new Error("decision not listed");
  }
  if (step === "decision-delete") {
    const [ip] = args; await login(); await page.navigate(BASE + "/blocklist"); await waitText("Each address is listed once"); await page.sleep(500);
    const ROW = `[...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes(${JSON.stringify(ip)}))`;
    out.deleted = 0; out.rows = [];
    for (let i = 0; i < 6; i++) {
      const row = await page.evaluate(`(() => { const row = ${ROW}; if (!row) return null; const b = [...row.querySelectorAll('button')].find((b) => /delete/i.test(b.textContent)); if (!b) return { text: row.innerText, button: false }; const text = row.innerText; b.click(); return { text, button: true }; })()`);
      if (!row) break; if (!row.button) throw new Error("no delete button for " + ip);
      const label = row.text.replace(/[\t\n]+/g, " | ").slice(0, 160); out.rows.push(label);
      await page.waitFor(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText === ${JSON.stringify(row.text)}) || document.querySelector('[role=alert]')`, { timeout: 30000 });
      const errors = await alerts(); if (errors.length) throw new Error("alert: " + errors.join(" | ")); out.deleted++; await page.sleep(800);
    }
    if (!out.deleted) throw new Error("no decision row for " + ip);
    out.dialogs = page.dialogs; await shot("deleted");
  }
  if (step === "allowlist") {
    const [ip] = args; await login(); await page.navigate(BASE + "/allowlist"); await waitText("Allowlist entries"); await page.sleep(300);
    await page.fill("#entry-value", ip); await page.fill("#entry-note", "T2.7 walk");
    await page.click("form:has(#entry-value) button[type=submit]"); await waitText("Allowlist entry added.", 30000);
    await waitText(ip, 15000); out.listed = true; await shot("added");
  }
  if (step === "allowlist-delete") {
    const [ip] = args; await login(); await page.navigate(BASE + "/allowlist"); await waitText("Allowlist entries"); await page.sleep(500);
    const ok = await page.evaluate(`(() => { const row = [...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes(${JSON.stringify(ip)})); const b = row && [...row.querySelectorAll('button')].find((b) => /delete|remove/i.test(b.textContent)); if (!b) return false; b.click(); return true; })()`);
    if (!ok) throw new Error("no delete button for " + ip);
    await waitText("Allowlist entry deleted.", 30000); out.dialogs = page.dialogs; await shot("deleted");
  }
  if (step === "hub-update") {
    await login(); await page.navigate(BASE + "/security/crowdsec"); await waitText("Hub items"); await page.clickText("Update index");
    await waitText("Hub result:", 150000); await shot("result"); out.result = (await text()).match(/Hub result: \w+/)?.[0] ?? null;
    out.rows = await page.evaluate("document.querySelectorAll('tbody tr').length");
  }
  if (step === "geoip") {
    await login(); await page.navigate(BASE + "/security/visitor-ip"); await waitText("GeoIP"); await page.sleep(500);
    out.before = (await text()).replace(/\s+/g, " ").slice(0, 300);
    await page.clickText("Download / Update database"); await page.waitFor("/Available|rolled_back|failed/.test(document.body.innerText) || document.querySelector('[role=alert]')", { timeout: 180000 });
    const errors = await alerts(); if (errors.length) throw new Error(errors.join(" | "));
    await page.check("[formcontrolname=enabled]", true); out.apply = await submitAndWait("text:Save settings"); await shot("enabled");
    const body = await text(); out.available = /Available/.test(body); out.attribution = /DB-IP/.test(body) && /Creative Commons/.test(body);
    out.status = (await api("/security/geoip")).body; if (!out.available || !out.attribution) throw new Error("geoip page incomplete");
  }
  if (step === "trusted-proxies") {
    const [cidrs] = args; await login(); await page.navigate(BASE + "/security/visitor-ip"); await waitText("Trusted proxies"); await page.sleep(500);
    await page.fill("#manual-proxies", cidrs.split(",").join("\n")); out.apply = await submitAndWait("text:Save settings");
    await page.clickText("Refresh Cloudflare ranges"); await page.waitFor("/Cloudflare ranges: [1-9]/.test(document.body.innerText) || document.querySelector('[role=alert]')", { timeout: 120000 });
    const errors = await alerts(); if (errors.length) throw new Error(errors.join(" | ")); await shot("saved");
    out.status = (await api("/security/trusted-proxies")).body;
  }
  if (step === "admin-host") {
    const [certName, cidrs] = args; await login(); await page.navigate(BASE + "/security/admin"); await waitText("Admin host"); await page.sleep(800);
    await page.fill("#admin-domain", "admin.test"); await page.sleep(300); await selectByText("#admin-certificate", certName);
    await page.fill("#admin-cidrs", cidrs.split(",").join("\n")); await page.check("fieldset [formcontrolname=enabled]", true); await page.sleep(300);
    out.warning = await page.evaluate("document.querySelector('.warning')?.innerText ?? ''"); await shot("form");
    out.apply = await submitAndWait("text:Save settings"); await shot("saved");
    out.adminHost = (await api("/settings")).body?.security?.adminHost;
  }
  if (step === "admin-tls") {
    await login(); await page.navigate(BASE + "/dashboard"); await page.sleep(1500); await shot("overview");
    out.cookies = await page.cookies(); out.session = out.cookies.find((c) => c.name === "npc_session") ?? null; out.origin = await page.evaluate("location.origin");
    if (!out.session?.secure || !out.session.httpOnly) throw new Error("session cookie not Secure/HttpOnly: " + JSON.stringify(out.session));
    out.dashboard = (await text()).replace(/\s+/g, " ").slice(0, 200);
  }
  if (step === "confirm-dialogs") {
    const [hostId, certPem, keyPem] = args; await login(); out.checks = [];
    const { readFileSync } = await import("node:fs");
    await page.cdp("Network.enable"); out.mutations = []; const t0 = Date.now();
    page.on("Network.requestWillBeSent", (e) => { if (["DELETE", "POST"].includes(e.request.method)) out.mutations.push({ at: Date.now() - t0, m: e.request.method, url: e.request.url.replace(/^.*\/api\/v1/, ""), stack: (e.initiator?.stack?.callFrames ?? []).slice(0, 3).map((f) => `${f.functionName || "?"}@${f.url.split("/").pop()}:${f.lineNumber}`).join(" < ") }); });
    const DIALOG = "document.querySelector('dialog[open] [data-confirm-accept]')";
    const rowButton = async (needle, label) => { const ok = await page.evaluate(`(() => { const row = [...document.querySelectorAll('tbody tr, li, article')].find((r) => r.innerText.includes(${JSON.stringify(needle)})); const b = row && [...row.querySelectorAll('button')].find((b) => b.textContent.trim().startsWith(${JSON.stringify(label)})); if (!b) return false; b.click(); return true; })()`); if (!ok) throw new Error(`no ${label} button for ${needle}`); };
    const expectDialog = async (needle) => { await page.waitFor(DIALOG, { timeout: 5000 }); const text = await page.evaluate("document.querySelector('dialog[open]')?.innerText ?? ''"); if (!text.includes(needle)) throw new Error(`dialog text lacks ${needle}: ${text.slice(0, 120)}`); return text.replace(/\s+/g, " ").slice(0, 160); };
    const cancel = async () => { await page.click("dialog[open] [data-confirm-cancel]"); await page.waitFor(`!${DIALOG}`, { timeout: 5000 }); };
    const accept = async () => { await page.click("dialog[open] [data-confirm-accept]"); await page.waitFor(`!${DIALOG}`, { timeout: 5000 }); };
    const gone = (needle) => page.waitFor(`!document.body.innerText.includes(${JSON.stringify(needle)})`, { timeout: 20000 });
    const still = async (needle) => { await page.sleep(400); if (!(await text()).includes(needle)) throw new Error(`${needle} vanished after cancel`); };
    const flow = async (name, path, needle, label, shotName) => {
      await page.navigate(BASE + path); await page.waitFor(`document.body.innerText.includes(${JSON.stringify(needle)})`, { timeout: 15000 }); await page.sleep(300);
      await rowButton(needle, label); const dialogText = await expectDialog(needle); if (shotName) await shot(shotName);
      await cancel(); await still(needle);
      await rowButton(needle, label); await expectDialog(needle); await accept(); await gone(needle);
      out.checks.push({ name, dialogText, at: Date.now() - t0 });
    };
    out.cleaned = [];
    for (const h of ((await api("/proxy-hosts?perPage=200")).body?.items ?? []).filter((h) => h.domainNames?.includes("t210.acceptance.test"))) out.cleaned.push(["host", h.id, (await api(`/proxy-hosts/${h.id}`, "DELETE")).status]);
    for (const l of ((await api("/access-lists?perPage=200")).body?.items ?? []).filter((l) => l.name === "T2.10 list")) out.cleaned.push(["list", l.id, (await api(`/access-lists/${l.id}`, "DELETE")).status]);
    for (const c of ((await api("/certificates?perPage=200")).body?.items ?? []).filter((c) => c.name === "T2.10 cert")) out.cleaned.push(["cert", c.id, (await api(`/certificates/${c.id}`, "DELETE")).status]);
    for (const d of ((await api("/security/decisions?perPage=50")).body?.items ?? []).filter((d) => d.value === "198.51.100.77")) out.cleaned.push(["decision", d.id, (await api(`/security/decisions/${d.id}`, "DELETE")).status]);
    out.cleaned.push(["entry", "198.51.100.78", (await api("/security/allowlists/npc-private/entries/198.51.100.78", "DELETE")).status]);
    for (const x of ((await api(`/proxy-hosts/${hostId}/waf-exclusions`)).body ?? [])) if (x.value === "/t210") out.cleaned.push(["exclusion", x.id, (await api(`/proxy-hosts/${hostId}/waf-exclusions/${x.id}`, "DELETE")).status]);
    const host = await api("/proxy-hosts", "POST", { domainNames: ["t210.acceptance.test"], forwardScheme: "http", forwardHost: "host.docker.internal", forwardPort: 18099, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: false, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] });
    const list = await api("/access-lists", "POST", { name: "T2.10 list", satisfyAny: false, passAuth: false, clients: [{ address: "203.0.113.0/24", directive: "deny" }], auth: [] });
    const cert = await api("/certificates", "POST", { provider: "custom", name: "T2.10 cert", certificatePem: readFileSync(certPem, "utf8"), privateKeyPem: readFileSync(keyPem, "utf8") });
    const decision = await api("/security/decisions", "POST", { value: "198.51.100.77", type: "ban", duration: "5m", reason: "T2.10 walk" });
    const entry = await api("/security/allowlists/npc-private/entries", "POST", { value: "198.51.100.78", expiresAt: null, note: "T2.10 walk" });
    const exclusion = await api(`/proxy-hosts/${hostId}/waf-exclusions`, "POST", { kind: "path", value: "/t210", note: "T2.10 walk" });
    out.fixtures = { host: host.status, list: list.status, cert: cert.status, decision: decision.status, entry: entry.status, exclusion: exclusion.status };
    if ([host, list, cert, decision, entry, exclusion].some((r) => r.status >= 300)) throw new Error("fixture creation failed: " + JSON.stringify(out.fixtures));
    await flow("host", "/hosts/proxy", "t210.acceptance.test", "Delete", "host");
    await flow("access-list", "/access-lists", "T2.10 list", "Delete", "access-list");
    await flow("decision", "/blocklist", "198.51.100.77", "", "decision");
    await flow("allowlist", "/allowlist", "198.51.100.78", "Delete", "allowlist");
    await flow("exclusion", `/hosts/proxy/${hostId}/edit`, "/t210", "Delete exclusion", "exclusion");
    const certId = cert.body?.item?.id ?? cert.body?.id; await page.navigate(`${BASE}/certificates/${certId}`); await waitText("T2.10 cert"); await page.sleep(300);
    await page.clickText("Delete"); const certDialog = await expectDialog("T2.10 cert"); await shot("certificate"); await cancel(); await still("T2.10 cert");
    await page.clickText("Delete"); await expectDialog("T2.10 cert"); await accept(); await waitText("Certificate deleted.", 15000);
    out.checks.push({ name: "certificate", dialogText: certDialog });
    await page.navigate(BASE + "/security/crowdsec"); await waitText("Hub items"); await page.clickText("Update index"); await waitText("Hub result:", 150000); out.hub = (await text()).match(/Hub result: \w+/)?.[0] ?? null;
    out.nativeDialogs = page.dialogs; if (page.dialogs.length) throw new Error("native dialog used: " + page.dialogs.join(" | "));
    const left = await Promise.all([api("/proxy-hosts?perPage=200"), api("/access-lists?perPage=200"), api("/certificates?perPage=200")]);
    out.leftovers = { host: JSON.stringify(left[0].body).includes("t210.acceptance.test"), list: JSON.stringify(left[1].body).includes("T2.10 list"), cert: JSON.stringify(left[2].body).includes("T2.10 cert") };
    if (Object.values(out.leftovers).some(Boolean)) throw new Error("fixture not deleted: " + JSON.stringify(out.leftovers));
  }
  if (step === "client-ca-wizard") {
    const [hostId, caPem] = args; await login(); const { readFileSync } = await import("node:fs");
    await page.navigate(BASE + "/certificates/request"); await waitText("Upload client CA"); await page.clickText("Upload client CA"); await page.sleep(300);
    await page.fill("#certificate-name", "T2.11 CA"); await page.fill("#certificate-pem", readFileSync(caPem, "utf8")); await page.sleep(200); await shot("form");
    await page.clickText("Review"); await waitText("Review client CA"); await shot("review");
    await page.clickText("Submit certificate"); await page.waitFor("!/Request in progress/.test(document.body.innerText) && /T2\\.11 CA/.test(document.body.innerText)", { timeout: 30000 }); await page.sleep(800); await shot("result");
    const list = await api("/certificates?perPage=200"); const ca = (list.body?.items ?? []).find((c) => c.name === "T2.11 CA");
    if (!ca) throw new Error("CA not listed by the API: " + JSON.stringify(list.body).slice(0, 200));
    out.ca = { id: ca.id, kind: ca.kind, keyType: ca.keyType, status: ca.status };
    if (ca.kind !== "client_ca" || ca.keyType !== null) throw new Error("unexpected CA record: " + JSON.stringify(out.ca));
    await page.navigate(BASE + "/certificates"); await waitText("T2.11 CA"); await page.sleep(300); await shot("list");
    const row = await page.evaluate(`[...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes('T2.11 CA'))?.innerText.replace(/\\s+/g, ' ') ?? ''`);
    out.listRow = row; if (!/Client CA/.test(row) || !/—/.test(row)) throw new Error("list row lacks kind or dash: " + row);
    await page.navigate(`${BASE}/certificates/${ca.id}`); await waitText("T2.11 CA"); await page.sleep(300); await shot("detail");
    const detail = (await text()).replace(/\s+/g, " "); out.detail = detail.slice(detail.indexOf("Kind"), detail.indexOf("Kind") + 160);
    if (!/Kind Client CA/.test(detail) || /Domains/.test(out.detail)) throw new Error("detail page rendering: " + out.detail);
    await page.navigate(`${BASE}/hosts/proxy/${hostId}/edit`); await page.waitFor("document.querySelector('[formcontrolname=clientCaCertificateId]')", { timeout: 15000 }); await page.sleep(300);
    out.caOptions = await page.evaluate("[...document.querySelector('[formcontrolname=clientCaCertificateId]').options].map((o) => o.textContent.trim())");
    if (!out.caOptions.some((o) => o.includes("T2.11 CA"))) throw new Error("host form does not offer the CA: " + JSON.stringify(out.caOptions));
    await shot("host-form"); out.nativeDialogs = page.dialogs;
  }
  if (step === "unban") {
    const [ip] = args; await login(); await page.navigate(BASE + "/blocklist"); await waitText("Each address is listed once"); await page.sleep(500);
    out.before = await page.evaluate(`[...document.querySelectorAll('tbody tr')].filter((r) => r.innerText.includes(${JSON.stringify(ip)})).map((r) => r.innerText.replace(/\\s+/g, ' ').slice(0, 140))`);
    if (!out.before.length) throw new Error("no decision row for " + ip);
    const ok = await page.evaluate(`(() => { const row = [...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes(${JSON.stringify(ip)})); const b = row && [...row.querySelectorAll('button')].find((b) => (b.getAttribute('aria-label') ?? b.textContent.trim()).startsWith('Unban')); if (!b) return false; b.click(); return true; })()`);
    if (!ok) throw new Error("no Unban button for " + ip);
    await page.waitFor("document.querySelector('dialog[open] [data-confirm-accept]')", { timeout: 5000 });
    out.dialog = (await page.evaluate("document.querySelector('dialog[open]')?.innerText ?? ''")).replace(/\s+/g, " ").slice(0, 160); await shot("dialog");
    await page.click("dialog[open] [data-confirm-accept]"); await waitText("Address unbanned.", 30000);
    await page.waitFor(`![...document.querySelectorAll('tbody tr')].some((r) => r.innerText.includes(${JSON.stringify(ip)}))`, { timeout: 30000 }); await shot("after");
    out.remaining = (await api("/security/decisions?perPage=50")).body; out.note = await page.evaluate("[...document.querySelectorAll('small')].map((s) => s.innerText).find((t) => /each address is listed once/i.test(t)) ?? null");
    if (JSON.stringify(out.remaining).includes(ip)) throw new Error("decisions remain for " + ip); out.nativeDialogs = page.dialogs;
  }
  if (step === "confirm-probe") {
    await login(); const host = await api("/proxy-hosts", "POST", { domainNames: ["probe.acceptance.test"], forwardScheme: "http", forwardHost: "host.docker.internal", forwardPort: 18099, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: false, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] });
    const id = host.body?.item?.id; if (!id) throw new Error("fixture: " + JSON.stringify(host.body).slice(0, 200));
    await page.navigate(BASE + "/hosts/proxy"); await waitText("probe.acceptance.test"); await page.sleep(500);
    const clickDelete = () => page.evaluate(`(() => { const row = [...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes('probe.acceptance.test')); const b = row && [...row.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Delete'); if (!b) return false; b.click(); return true; })()`);
    if (!await clickDelete()) throw new Error("no Delete button"); await page.waitFor("document.querySelector('dialog[open] [data-confirm-cancel]')", { timeout: 5000 });
    out.dialog1 = await page.evaluate("document.querySelector('dialog[open]')?.innerText.replace(/\\s+/g, ' ')");
    out.cancelButton = await page.evaluate("(() => { const b = document.querySelector('dialog[open] [data-confirm-cancel]'); return b ? { text: b.textContent.trim(), type: b.type, disabled: b.disabled } : null; })()");
    await page.click("dialog[open] [data-confirm-cancel]"); await page.sleep(3000);
    out.openAfterCancel = await page.evaluate("!!document.querySelector('dialog[open]')");
    out.existsAfterCancel = (await api(`/proxy-hosts/${id}`)).status; out.textAfterCancel = (await text()).includes("probe.acceptance.test");
    if (out.existsAfterCancel !== 200) throw new Error("Cancel deleted the host (status " + out.existsAfterCancel + ")");
    if (!await clickDelete()) throw new Error("no Delete button (second)"); await page.waitFor("document.querySelector('dialog[open] [data-confirm-accept]')", { timeout: 5000 });
    await page.click("dialog[open] [data-confirm-accept]"); await page.waitFor("!document.body.innerText.includes('probe.acceptance.test')", { timeout: 30000 });
    out.existsAfterAccept = (await api(`/proxy-hosts/${id}`)).status; out.nativeDialogs = page.dialogs;
    if (out.existsAfterAccept !== 404) throw new Error("accept did not delete (status " + out.existsAfterAccept + ")");
  }
  if (step === "confirm-probe2") {
    await page.cdp("Network.enable"); out.deletes = []; const t0 = Date.now(); const mark = (label) => { out.marks ??= []; out.marks.push([Date.now() - t0, label]); };
    page.on("Network.requestWillBeSent", (e) => { if (e.request.method === "DELETE") out.deletes.push({ at: Date.now() - t0, url: e.request.url, initiator: e.initiator?.type, stack: (e.initiator?.stack?.callFrames ?? []).slice(0, 6).map((f) => `${f.functionName || "?"}@${f.url.split("/").pop()}:${f.lineNumber}`) }); });
    await login(); const host = await api("/proxy-hosts", "POST", { domainNames: ["probe2.acceptance.test"], forwardScheme: "http", forwardHost: "host.docker.internal", forwardPort: 18099, certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, allowWebsocketUpgrade: false, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: "", enabled: true, locations: [] });
    const id = host.body?.item?.id; if (!id) throw new Error("fixture: " + JSON.stringify(host.body).slice(0, 200));
    await page.navigate(BASE + "/hosts/proxy"); await waitText("probe2.acceptance.test"); await page.sleep(500); mark("page ready");
    const clickDelete = () => page.evaluate(`(() => { const row = [...document.querySelectorAll('tbody tr')].find((r) => r.innerText.includes('probe2.acceptance.test')); const b = row && [...row.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Delete'); if (!b) return false; b.click(); return true; })()`);
    await clickDelete(); mark("click 1"); await page.waitFor("document.querySelector('dialog[open] [data-confirm-cancel]')", { timeout: 5000 }); mark("dialog 1 open");
    await page.click("dialog[open] [data-confirm-cancel]"); mark("cancel 1"); await page.sleep(2000);
    out.afterCancel = { dialogOpen: await page.evaluate("!!document.querySelector('dialog[open]')"), exists: (await api(`/proxy-hosts/${id}`)).status };
    await clickDelete(); mark("click 2"); await page.sleep(300);
    out.afterClick2 = { dialogOpen: await page.evaluate("!!document.querySelector('dialog[open]')"), dialogText: await page.evaluate("document.querySelector('dialog[open]')?.innerText.replace(/\\s+/g, ' ') ?? null") };
    await page.sleep(12000); mark("12 s after click 2, no accept");
    out.afterWait = { exists: (await api(`/proxy-hosts/${id}`)).status, deletesSoFar: out.deletes.length, toast: await page.evaluate("[...document.querySelectorAll('[role=status], [role=alert], .toast')].map((e) => e.innerText.trim()).filter(Boolean).slice(0, 3)") };
    if (await page.evaluate("!!document.querySelector('dialog[open] [data-confirm-accept]')")) { await page.click("dialog[open] [data-confirm-accept]"); mark("accept 2"); await page.sleep(12000); }
    out.final = { exists: (await api(`/proxy-hosts/${id}`)).status, deletes: out.deletes.length };
    if (out.final.exists !== 404) await api(`/proxy-hosts/${id}`, "DELETE");
  }
  if (step === "p3-pages") {
    await login(); out.pages = {};
    const routes = ["/updates/inventory", "/updates/releases", "/updates/advisories", "/updates/sources", "/updates/policy",
      "/notifications/channels", "/notifications/events", "/notifications/delivery", "/notifications/settings"];
    for (const route of routes) {
      await page.navigate(BASE + route); await page.sleep(1500);
      const errors = await alerts(); const name = route.slice(1).replace(/\//g, "-"); await shot(name);
      out.pages[route] = { path: await page.evaluate("location.pathname"), errors, text: (await text()).replace(/\s+/g, " ").slice(0, 220) };
      if (errors.length) throw new Error(`${route}: ${errors.join(" | ")}`);
    }
    await page.navigate(BASE + "/dashboard"); await page.sleep(1800); await shot("dashboard");
    const dash = await text(); out.dashboard = dash.replace(/\s+/g, " ").slice(0, 500);
    if (!/Updates/.test(dash) || !/Notifications/.test(dash)) throw new Error("dashboard lacks the P3 cards");
    out.nav = await page.evaluate("[...document.querySelectorAll('nav a')].map((a) => a.getAttribute('href'))");
    if (!out.nav.includes("/updates") || !out.nav.includes("/notifications")) throw new Error("navigation lacks the P3 entries: " + JSON.stringify(out.nav));
    out.consoleErrorsSeen = page.consoleErrors;
  }
  if (step === "viewer") {
    const [email, password] = args; await login(email, password); out.checks = {};
    await page.navigate(BASE + "/blocklist"); await waitText("Each address is listed once"); await page.sleep(500);
    out.checks.addDecision = await page.evaluate("[...document.querySelectorAll('button')].some((b) => b.textContent.trim() === 'Add to blocklist')");
    await page.navigate(BASE + "/security/waf"); await waitText("AppSec engine"); out.checks.readOnly = await page.evaluate("document.body.innerText.includes('Read only')");
    out.checks.saveButton = await page.evaluate("[...document.querySelectorAll('button')].some((b) => b.textContent.trim() === 'Save settings')"); await shot("waf");
    await page.navigate(BASE + "/alerts"); await page.sleep(1500); out.checks.excludeControls = await page.evaluate("document.querySelectorAll('select[id^=alert-host-]').length");
    if (out.checks.addDecision || !out.checks.readOnly || out.checks.saveButton || out.checks.excludeControls) throw new Error("viewer sees mutation controls: " + JSON.stringify(out.checks));
  }
  out.ok = true; out.consoleErrors = page.consoleErrors;
} catch (error) { out.error = String(error); out.consoleErrors = page.consoleErrors; try { await shot("FAIL"); out.text = (await text()).slice(0, 800); } catch {} }
finally { await page.close(); appendFileSync(`${SHOTS}/walk.jsonl`, JSON.stringify(out) + "\n"); console.log(JSON.stringify(out, null, 1).slice(0, 3000)); if (!out.ok) process.exit(1); }
