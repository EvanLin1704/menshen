import { expect, test } from "bun:test";
import { createOutbox, backoffMs } from "./outbox";
import { createSender } from "./sender";
import { DeliveryError } from "./common";
import { createTelegramSender } from "./senders/telegram";
import { renderEvent } from "./render";
import { notifyFixture, telegramInput, settle } from "./testing";

test("outbox retries follow 1m/2m/4m to 1h, stop at 20, isolate channels and allow manual retry", async () => {
  const f = notifyFixture(); let broken = true;
  const attempts: number[] = [];
  const sender = createSender({ ...f, deliver: (channel) => {
    if (channel.name === "Broken" && broken) { attempts.push(f.clock.now().getTime()); return Promise.reject(new Error("private-token-in-provider-error")); }
    return Promise.resolve();
  } });
  try {
    const bad = f.channels.create({ ...telegramInput, name: "Broken" }); const good = f.channels.create(telegramInput); const event = f.emit();
    const badRow = f.outbox.enqueue(bad.id, event, renderEvent(event)); const goodRow = f.outbox.enqueue(good.id, event, renderEvent(event));
    await settle(); expect(f.outbox.get(goodRow.id)).toMatchObject({ status: "sent", attempts: 1 });
    for (let attempt = 1; attempt <= 20; attempt++) {
      const row = f.outbox.get(badRow.id); expect(row.attempts).toBe(attempt);
      expect(row.lastError).toBe("Notification delivery failed");
      if (attempt === 20) { expect(row.status).toBe("failed"); expect(row.nextAttemptAt).toBeNull(); break; }
      expect(row.status).toBe("queued"); expect(Date.parse(row.nextAttemptAt!) - f.clock.now().getTime()).toBe(backoffMs(attempt));
      await f.clock.advance(backoffMs(attempt) - 1); expect(f.outbox.get(badRow.id).attempts).toBe(attempt);
      await f.clock.advance(1);
    }
    expect(attempts).toHaveLength(20); expect(backoffMs(1)).toBe(60000); expect(backoffMs(2)).toBe(120000); expect(backoffMs(3)).toBe(240000); expect(backoffMs(20)).toBe(3600000);
    expect(() => f.outbox.retry(goodRow.id)).toThrow("Only queued or failed");
    broken = false; f.outbox.retry(badRow.id); await settle(); expect(f.outbox.get(badRow.id)).toMatchObject({ status: "sent", attempts: 1, lastError: null });
    expect(JSON.stringify(f.outbox.list({}))).not.toContain("payload");
    expect(f.outbox.list({ channelId: good.id, status: "sent", page: 1, perPage: 1 })).toMatchObject({ total: 1 });
    expect(f.outbox.list({ page: 2, perPage: 1 }).items).toHaveLength(1);
  } finally { await sender.stop(); f.cleanup(); }
});

test("queued retry wakes the sender immediately, preserves attempts and the retry window, and refuses sent rows", async () => {
  const f = notifyFixture(); let broken = true, sends = 0;
  const sender = createSender({ ...f, deliver: () => {
    sends++; return broken ? Promise.reject(new DeliveryError("Safe failure")) : Promise.resolve();
  } });
  try {
    const channel = f.channels.create(telegramInput), event = f.emit();
    const row = f.outbox.enqueue(channel.id, event, renderEvent(event));
    await settle();
    f.db.execute("UPDATE outbox SET attempts = 7, next_attempt_at = ? WHERE id = ?", ["2026-10-30T01:00:00.000Z", row.id]);
    const before = f.outbox.stored(row.id); let wakes = 0, audits = 0;
    const unsubscribe = f.outbox.subscribe(() => { wakes++; });
    broken = false;
    const retried = f.outbox.retry(row.id, (item) => { audits++; expect(item.attempts).toBe(7); });
    expect(retried).toMatchObject({ status: "queued", attempts: 7, nextAttemptAt: f.clock.now().toISOString(), lastError: "Safe failure", createdAt: row.createdAt });
    expect(f.outbox.stored(row.id).payload).toBe(before.payload);
    expect(wakes).toBe(1); expect(audits).toBe(1); unsubscribe();
    await settle(); expect(sends).toBe(2); expect(f.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 8 });
    try { f.outbox.retry(row.id); throw new Error("Expected conflict"); }
    catch (error) { expect(error).toMatchObject({ status: 409, code: "conflict" }); }
  } finally { await sender.stop(); f.cleanup(); }
});

test("queued retry rolls back its schedule when the audit fails", () => {
  const f = notifyFixture();
  try {
    const channel = f.channels.create(telegramInput), event = f.emit();
    const row = f.outbox.enqueue(channel.id, event, renderEvent(event), new Date("2026-10-30T01:00:00.000Z"));
    let wakes = 0; f.outbox.subscribe(() => { wakes++; });
    expect(() => f.outbox.retry(row.id, () => { throw new Error("Audit unavailable"); })).toThrow("Audit unavailable");
    expect(f.outbox.get(row.id)).toEqual(row); expect(wakes).toBe(0);
  } finally { f.cleanup(); }
});

test("429 retry_after controls the retry timer and a restart resumes queued deliveries", async () => {
  const f = notifyFixture(); let calls = 0;
  const telegram = createTelegramSender({ clock: f.clock, fetch: () => {
    calls++; return Promise.resolve(calls === 1 ? Response.json({ ok: false, parameters: { retry_after: 180 } }, { status: 429 }) : Response.json({ ok: true }));
  } });
  const deliver = (channel: ReturnType<typeof f.channels.get>, secret: string | null, payload: Parameters<typeof f.outbox.enqueue>[2], signal: AbortSignal) => {
    if (channel.kind !== "telegram") throw new Error("Fixture"); return telegram(channel.config, secret, payload, signal);
  };
  let sender = createSender({ ...f, deliver: (channel, secret, payload, signal) => deliver(channel, secret, payload.rendered, signal) });
  try {
    const channel = f.channels.create(telegramInput); const event = f.emit(); const row = f.outbox.enqueue(channel.id, event, renderEvent(event));
    await settle(); expect(calls).toBe(1); expect(f.outbox.get(row.id).nextAttemptAt).toBe("2026-10-30T00:03:00.000Z");
    await sender.stop();
    const restarted = createOutbox(f); sender = createSender({ ...f, outbox: restarted, deliver: (channel, secret, payload, signal) => deliver(channel, secret, payload.rendered, signal) });
    await f.clock.advance(179999); expect(calls).toBe(1); await f.clock.advance(1);
    expect(calls).toBe(2); expect(restarted.get(row.id).status).toBe("sent");
  } finally { await sender.stop(); f.cleanup(); }
});

test("sender sleeps without polling, wakes on inserts and deferrals, and does not block another channel", async () => {
  const f = notifyFixture(); let unblock = () => {}; let idleQueries = 0;
  const query = f.db.query.bind(f.db);
  f.db.query = (...args) => { idleQueries++; return query(...args); };
  const sender = createSender({ ...f, deliver: (channel) => channel.name === "Slow" ? new Promise<void>((resolve) => { unblock = resolve; }) : Promise.resolve() });
  try {
    await settle(); const idle = idleQueries; await f.clock.advance(60000); expect(idleQueries).toBe(idle);
    const slow = f.channels.create({ ...telegramInput, name: "Slow" }); const fast = f.channels.create(telegramInput); const event = f.emit();
    const a = f.outbox.enqueue(slow.id, event, renderEvent(event)); const b = f.outbox.enqueue(fast.id, event, renderEvent(event), new Date(f.clock.now().getTime() + 1000));
    await settle(); expect(f.outbox.get(a.id).attempts).toBe(1); expect(f.outbox.get(b.id).attempts).toBe(0);
    await f.clock.advance(1000); expect(f.outbox.get(b.id).status).toBe("sent");
    unblock(); await settle(); expect(f.outbox.get(a.id).status).toBe("sent");
  } finally { unblock(); await sender.stop(); f.cleanup(); }
});

test("daily retention removes every row older than 30 days and enforces the 24-hour cap", async () => {
  const f = notifyFixture();
  const sender = createSender({ ...f, deliver: () => Promise.resolve() });
  try {
    const channel = f.channels.create(telegramInput); const event = f.emit(); const row = f.outbox.enqueue(channel.id, event, renderEvent(event));
    await settle(); const pending = f.outbox.markDigest(channel.id, f.emit({ subject: "pending" }));
    const failed = f.outbox.enqueue(channel.id, f.emit({ subject: "expired" }), renderEvent(event), new Date(f.clock.now().getTime() + 86400000 * 40));
    f.db.execute("UPDATE outbox SET created_at = ? WHERE id = ?", ["2026-10-28T00:00:00.000Z", failed.id]);
    f.outbox.begin(failed.id); expect(f.outbox.failed(failed.id, new DeliveryError("Safe error")).status).toBe("failed");
    await f.clock.advance(31 * 86400000);
    expect(() => f.outbox.get(row.id)).toThrow("not found"); expect(() => f.outbox.get(failed.id)).toThrow("not found");
    expect(() => f.outbox.get(pending.id)).toThrow("not found");
  } finally { await sender.stop(); f.cleanup(); }
});

test("stop finishes in-flight work or aborts it within two seconds and leaves retries durable", async () => {
  const f = notifyFixture(); let aborted = false;
  const sender = createSender({ ...f, deliver: (_channel, _secret, _payload, signal) => {
    signal.addEventListener("abort", () => { aborted = true; }); return new Promise(() => {});
  } });
  try {
    const channel = f.channels.create(telegramInput); const event = f.emit(); const row = f.outbox.enqueue(channel.id, event, renderEvent(event));
    await settle(); const started = performance.now(); await sender.stop(5);
    expect(performance.now() - started).toBeLessThan(2000); expect(aborted).toBe(true);
    expect(f.outbox.get(row.id)).toMatchObject({ status: "queued", attempts: 1, lastError: "Notification delivery aborted" });
    expect(f.clock.timers.size).toBe(0);
  } finally { await sender.stop(); f.cleanup(); }
});

test("restart refuses an exhausted attempt, while manual retry preserves creation time and opens a new retry window", async () => {
  const f = notifyFixture(); let sends = 0;
  const channel = f.channels.create(telegramInput), event = f.emit();
  const row = f.outbox.enqueue(channel.id, event, renderEvent(event));
  f.db.execute("UPDATE outbox SET attempts = 20, created_at = ? WHERE id = ?", ["2026-10-28T00:00:00.000Z", row.id]);
  const sender = createSender({ ...f, deliver: () => { sends++; return Promise.resolve(); } });
  try {
    await settle(); expect(sends).toBe(0); expect(f.outbox.get(row.id)).toMatchObject({ status: "failed", attempts: 20 });
    f.outbox.retry(row.id); await settle(); expect(sends).toBe(1);
    expect(f.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 1, createdAt: "2026-10-28T00:00:00.000Z" });
  } finally { await sender.stop(); f.cleanup(); }
});
