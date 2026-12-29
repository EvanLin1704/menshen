import { expect, test } from "bun:test";
import { EventTypeSchema, z } from "@npc/shared";
import type { Event } from "@npc/shared";
import type SMTPTransport from "nodemailer/lib/smtp-transport";
import type { SendMailOptions } from "nodemailer";
import { botToken, emailInput, TestClock, settle } from "../testing";
import { renderEvent, renderers } from "../render";
import { DeliveryError } from "../common";
import { createTelegramSender, telegramChunks } from "./telegram";
import { createEmailSender } from "./email";

const event: Event = { id: 1, type: "advisory", severity: "high", key: "test", title: "<script>& title", body: "<img src=x>& hostile\nbody",
  data: { component: "<nginx>", advisoryId: "CVE-2026-1000" }, occurrences: 1, delivery: "immediate", createdAt: "2026-10-30T00:00:00.000Z", lastSeenAt: "2026-10-30T00:00:00.000Z" };
const message = renderEvent(event, { language: "en" });
async function rejects(work: Promise<unknown>, message?: string) {
  await work.then(() => { throw new Error("Expected delivery failure"); }, (error: unknown) => {
    expect(error).toBeInstanceOf(DeliveryError); if (message) expect(String(error)).toContain(message);
  });
}
test("every event has an escaping renderer, bounded code fields, and only instance links", () => {
  expect(Object.keys(renderers).sort()).toEqual([...EventTypeSchema.options].sort());
  for (const type of EventTypeSchema.options) {
    const rendered = renderEvent({ ...event, type, body: "<&>".repeat(1333), data: { component: "<b>".repeat(200), url: "https://attacker.test" } });
    expect(rendered.html).not.toContain("<script>"); expect(rendered.html).not.toContain("<img"); expect(rendered.html).not.toContain("attacker.test");
    if (type !== "test") expect(rendered.html).toContain("<code>&lt;script&gt;&amp; title</code>"); expect(rendered.text.length).toBeLessThan(2500);
    expect(rendered.html).not.toContain("href=");
  }
  expect(renderEvent(event, { adminHost: "admin.example.test" }).html).toContain('href="https://admin.example.test/updates"');
  expect(renderEvent(event, { publicUrl: "https://public.example.test/a?token=sensitive" }).html).toContain('href="https://public.example.test/updates"');
  for (const publicUrl of ["javascript:alert(1)", "https://user:pass@example.test"]) expect(renderEvent(event, { publicUrl }).html).not.toContain("href=");
});

test("Telegram payload uses fixed destination, topic, HTML, redirect refusal and a deadline", async () => {
  const clock = new TestClock(); const calls: { url: string; init: RequestInit | undefined }[] = [];
  const send = createTelegramSender({ clock, fetch: (url, init) => { calls.push({ url, init }); return Promise.resolve(Response.json({ ok: true })); } });
  await send({ chatId: "-100123", threadId: 42 }, botToken, message, new AbortController().signal);
  const call = calls[0]; expect(call?.url).toBe(`https://api.telegram.org/bot${botToken}/sendMessage`);
  expect(call?.init).toMatchObject({ method: "POST", redirect: "error" });
  expect(call?.init?.signal).toBeInstanceOf(AbortSignal);
  expect(JSON.parse(z.string().parse(call?.init?.body))).toEqual({ chat_id: "-100123", message_thread_id: 42, text: message.html, parse_mode: "HTML", disable_web_page_preview: true });
  expect(message.html).toContain("&lt;img src=x&gt;&amp;");
});

test("Telegram chunks remain below 4096 and preserve balanced markup, entities and Unicode", async () => {
  const html = `<b>Summary</b>\n<code>${"&lt;&amp;😀".repeat(1800)}</code>\n<a href="https://example.test/">Open</a>`;
  const chunks = telegramChunks(html); expect(chunks.length).toBeGreaterThan(2);
  for (const chunk of chunks) {
    expect(chunk.length).toBeLessThanOrEqual(4096);
    const stack: string[] = [];
    for (const tag of chunk.match(/<[^>]+>/g) ?? []) {
      if (tag.startsWith("</")) expect(stack.pop()).toBe(tag.slice(2, -1));
      else stack.push(/^<([a-z]+)/.exec(tag)?.[1] ?? "");
    }
    expect(stack).toHaveLength(0); expect(chunk.replaceAll("&lt;", "").replaceAll("&amp;", "")).not.toContain("&");
    expect(chunk).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u);
  }
  const content = (value: string) => value.replace(/<[^>]*>/g, "");
  expect(chunks.map(content).join("")).toBe(content(html));
  const clock = new TestClock(); const times: number[] = [];
  const send = createTelegramSender({ clock, fetch: () => { times.push(clock.now().getTime()); return Promise.resolve(Response.json({ ok: true })); } });
  const sending = send({ chatId: "1", threadId: null }, botToken, { ...message, html }, new AbortController().signal);
  await clock.advance(chunks.length * 1000); await sending;
  expect(times).toHaveLength(chunks.length); expect(times[1]! - times[0]!).toBe(1000);
});

test("Telegram honours 429 retry_after and enforces shared per-chat group pacing", async () => {
  const clock = new TestClock(); const times: number[] = []; let limited = true;
  const send = createTelegramSender({ clock, fetch: () => { times.push(clock.now().getTime()); return Promise.resolve(limited ?
    Response.json({ ok: false, description: `never expose ${botToken}`, parameters: { retry_after: 120 } }, { status: 429 }) : Response.json({ ok: true })); } });
  const signal = new AbortController().signal;
  try { await send({ chatId: "-123", threadId: null }, botToken, message, signal); throw new Error("Expected failure"); }
  catch (error) { expect(error).toBeInstanceOf(DeliveryError); expect(error).toMatchObject({ retryAfterMs: 120000 }); expect(String(error)).not.toContain(botToken); }
  limited = false;
  const retry = send({ chatId: "-123", threadId: null }, botToken, message, signal);
  await clock.advance(119999); expect(times).toHaveLength(1);
  await clock.advance(1); await retry; expect(times[1]! - times[0]!).toBe(120000);
  const jobs = Array.from({ length: 21 }, () => send({ chatId: "-456", threadId: null }, botToken, message, signal));
  await clock.advance(19000); expect(times).toHaveLength(22);
  await clock.advance(40999); expect(times).toHaveLength(22);
  await clock.advance(1); await Promise.all(jobs); expect(times).toHaveLength(23);
  expect(times.at(-1)! - times[2]!).toBe(60000);
});

test("Telegram bounds and validates responses, hides remote errors and aborts pacing", async () => {
  for (const response of [Response.json({ ok: false, description: botToken }), new Response("not-json"), new Response("x".repeat(65537)), Response.json({})]) {
    const clock = new TestClock(); const send = createTelegramSender({ clock, fetch: () => Promise.resolve(response) });
    await rejects(send({ chatId: "1", threadId: null }, botToken, message, new AbortController().signal));
  }
  const clock = new TestClock(); const send = createTelegramSender({ clock, fetch: () => Promise.reject(new Error(`https://api.telegram.org/bot${botToken}`)) });
  await rejects(send({ chatId: "1", threadId: null }, botToken, message, new AbortController().signal), "Telegram request failed");
  const abort = new AbortController(); const paced = send({ chatId: "1", threadId: null }, botToken, message, abort.signal);
  await settle(); abort.abort(); await rejects(paced);
  expect(clock.timers.size).toBe(0);
});

test("SMTP uses a fresh non-pooled TLS transport, exact severity lists, fallback, and both MIME parts", async () => {
  if (emailInput.kind !== "email") throw new Error("Fixture kind");
  const options: SMTPTransport.Options[] = []; const messages: SendMailOptions[] = []; let closed = 0;
  const send = createEmailSender((value) => { options.push(value); return {
    sendMail(value) { messages.push(value); return Promise.resolve({ rejected: [] }); }, close() { closed++; },
  }; });
  for (const severity of ["high", "medium", "low"] as const) await send(emailInput.config, "password-fixture", severity, message, new AbortController().signal);
  expect(options).toHaveLength(3); expect(closed).toBe(3);
  expect(options[0]).toMatchObject({ host: "smtp.example.test", port: 587, secure: false, requireTLS: true,
    tls: { minVersion: "TLSv1.2", rejectUnauthorized: true }, auth: { user: "operator", pass: "password-fixture" },
    connectionTimeout: 20000, greetingTimeout: 20000, socketTimeout: 20000, dnsTimeout: 20000, logger: false });
  expect(Reflect.get(options[0]!, "pool")).toBeUndefined();
  expect(messages.map((mail) => mail.to)).toEqual([["high@example.test"], ["critical@example.test"], ["low@example.test"]]);
  expect(messages[0]).toMatchObject({ subject: "[npc] high <script>& title", text: message.text });
  expect(messages[0]?.html).toContain('style="'); expect(messages[0]?.html).not.toContain("<img");
  await send({ ...emailInput.config, port: 465, security: "tls", username: null }, null, "critical", message, new AbortController().signal);
  expect(options.at(-1)).toMatchObject({ secure: true, requireTLS: false }); expect(options.at(-1)?.auth).toBeUndefined();
});

test("SMTP errors and rejected recipients are redacted, and abort destroys its active socket", async () => {
  if (emailInput.kind !== "email") throw new Error("Fixture kind");
  for (const outcome of [Promise.reject(new Error("smtp-password-fixture")), Promise.resolve({ rejected: ["private@example.test"] })]) {
    const send = createEmailSender(() => ({ sendMail: () => outcome, close() {} }));
    await rejects(send(emailInput.config, "smtp-password-fixture", "high", message, new AbortController().signal), "SMTP delivery failed");
  }
  const abort = new AbortController(); let options: SMTPTransport.Options | undefined; let closed = false;
  const send = createEmailSender((value) => { options = value; return { sendMail: () => new Promise(() => {}), close() { closed = true; } }; });
  const pending = send(emailInput.config, "fixture", "high", message, abort.signal);
  abort.abort(); await rejects(pending, "SMTP delivery failed"); expect(options?.socket?.destroyed).toBe(true); expect(closed).toBe(true);
  expect(z.string().parse(message.html)).not.toContain("smtp-password-fixture");
});
