import { spawn } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export async function launch({ width = 1280, height = 900, extraArgs = [] } = {}) {
  const profile = mkdtempSync(join(tmpdir(), "npc-cdp-"));
  const chrome = spawn("/usr/bin/google-chrome", [
    "--headless=new", "--remote-debugging-pipe", `--window-size=${width},${height}`, "--hide-scrollbars",
    `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-sync", "--disable-extensions", ...extraArgs, "about:blank",
  ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const input = chrome.stdio[3];
  const output = chrome.stdio[4];
  let id = 0;
  const pending = new Map();
  const listeners = new Set();
  let buffer = "";
  output.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    let index;
    while ((index = buffer.indexOf("\0")) >= 0) {
      const message = JSON.parse(buffer.slice(0, index));
      buffer = buffer.slice(index + 1);
      if (message.id && pending.has(message.id)) {
        const { resolve, reject } = pending.get(message.id);
        pending.delete(message.id);
        message.error ? reject(new Error(`${message.error.message} (${message.error.code})`)) : resolve(message.result);
      } else for (const listener of listeners) listener(message);
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const message = { id: ++id, method, params, ...(sessionId ? { sessionId } : {}) };
    pending.set(message.id, { resolve, reject });
    input.write(JSON.stringify(message) + "\0");
  });
  const { targetInfos } = await send("Target.getTargets");
  const page = targetInfos.find((target) => target.type === "page") ?? (await send("Target.createTarget", { url: "about:blank" }));
  const { sessionId } = await send("Target.attachToTarget", { targetId: page.targetId, flatten: true });
  const call = (method, params) => send(method, params, sessionId);
  await call("Page.enable");
  await call("Runtime.enable");
  const consoleErrors = [];
  const dialogs = [];
  listeners.add((message) => {
    if (message.sessionId !== sessionId) return;
    if (message.method === "Page.javascriptDialogOpening") { dialogs.push(message.params.message); void call("Page.handleJavaScriptDialog", { accept: true }); }
    if (message.method === "Runtime.exceptionThrown") consoleErrors.push(message.params.exceptionDetails.text ?? "exception");
    if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") consoleErrors.push(message.params.args.map((a) => a.value ?? a.description).join(" "));
  });
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const evaluate = async (expression) => {
    const result = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
    return result.result.value;
  };
  const api = {
    consoleErrors,
    dialogs,
    cdp: (method, params = {}) => call(method, params),
    on(method, handler) { listeners.add((message) => { if (message.sessionId === sessionId && message.method === method) handler(message.params); }); },
    async navigate(url) { await call("Page.navigate", { url }); await sleep(300); await api.waitFor("document.readyState === 'complete'"); },
    evaluate,
    async waitFor(expression, { timeout = 8000, interval = 100 } = {}) {
      const deadline = Date.now() + timeout;
      for (;;) {
        if (await evaluate(`!!(${expression})`)) return true;
        if (Date.now() > deadline) throw new Error(`Timeout waiting for: ${expression}`);
        await sleep(interval);
      }
    },
    url: () => evaluate("location.pathname + location.search"),
    text: (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)})?.textContent?.trim() ?? null`),
    bodyText: () => evaluate("document.body.innerText"),
    async fill(selector, value) {
      const ok = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false;
        const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, ${JSON.stringify(value)});
        el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); el.dispatchEvent(new Event('blur', { bubbles: true })); return true; })()`);
      if (!ok) throw new Error(`No element for ${selector}`);
      await sleep(50);
    },
    async check(selector, checked = true) {
      const ok = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false;
        if (el.checked !== ${checked}) el.click(); return true; })()`);
      if (!ok) throw new Error(`No element for ${selector}`);
    },
    async click(selector) {
      const ok = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
      if (!ok) throw new Error(`No element for ${selector}`);
      await sleep(150);
    },
    async clickText(text, tag = "button") {
      const ok = await evaluate(`(() => { const el = [...document.querySelectorAll(${JSON.stringify(tag)})].find((e) => e.textContent.trim() === ${JSON.stringify(text)} || e.textContent.trim().startsWith(${JSON.stringify(text)})); if (!el) return false; el.click(); return true; })()`);
      if (!ok) throw new Error(`No ${tag} with text ${text}`);
      await sleep(150);
    },
    cookies: async () => (await call("Network.getCookies")).cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite })),
    inputs: () => evaluate(`[...document.querySelectorAll('input,select,textarea,button')].map((e) => ({ tag: e.tagName, type: e.type, name: e.getAttribute('name') || e.getAttribute('formcontrolname') || e.id || null, placeholder: e.placeholder || null, text: e.tagName === 'BUTTON' ? e.textContent.trim().slice(0, 40) : undefined, disabled: e.disabled }))`),
    async shotElement(selector, path) {
      const rect = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(selector)})?.getBoundingClientRect(); return r ? { x: r.x, y: r.y, width: r.width, height: r.height } : null; })()`);
      if (!rect) throw new Error(`No element for ${selector}`);
      const { data } = await call("Page.captureScreenshot", { format: "png", clip: { ...rect, scale: 3 } });
      writeFileSync(path, Buffer.from(data, "base64")); return path;
    },
    async shot(path) { const { data } = await call("Page.captureScreenshot", { format: "png" }); writeFileSync(path, Buffer.from(data, "base64")); return path; },
    sleep,
    async close() { try { await send("Browser.close"); } catch {} chrome.kill("SIGTERM"); },
  };
  return api;
}
