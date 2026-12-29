import { expect, test } from "bun:test";
import { notifyFixture, telegramInput, botToken, settle } from "./testing";
import { createNotifyArea } from "./area";
import { renderEvent } from "./render";

test("channel secrets bind to the row storage context and list capacity is 50", () => {
  const f = notifyFixture();
  try {
    const a = f.channels.create(telegramInput), b = f.channels.create(telegramInput);
    const row = f.db.query<{ secret_enc: string }>("SELECT secret_enc FROM notification_channels WHERE id = ?", [a.id])[0]!;
    expect(f.secrets.open(row.secret_enc, `notifications.channel.${a.id}`)).toBe(botToken);
    expect(() => f.secrets.open(row.secret_enc, `notifications.channel.${b.id}`)).toThrow();
    for (let i = 2; i < 50; i++) f.channels.create(telegramInput);
    expect(f.channels.list().items).toHaveLength(50); expect(() => f.channels.create(telegramInput)).toThrow("At most 50");
  } finally { f.cleanup(); }
});

test.each(["secret", "config"] as const)("channel %s update expedites every queued row only for that channel and wakes delivery without resetting attempts", async (field) => {
  const f = notifyFixture(); const delivered: { secret: string | null; chatId: string }[] = [];
  const area = createNotifyArea({ ...f, now: f.clock.now, zone: "UTC", deliver: (channel, secret) => {
    if (channel.kind !== "telegram") throw new Error("Fixture");
    delivered.push({ secret, chatId: channel.config.chatId }); return Promise.resolve();
  } });
  try {
    const channel = area.channels.create(telegramInput), other = area.channels.create(telegramInput);
    const future = new Date("2026-10-30T01:00:00.000Z");
    const event = f.emit({ type: "test" });
    const rows = [event, f.emit({ type: "test", subject: "second" })].map((event) => area.outbox.enqueue(channel.id, event, renderEvent(event), future));
    const untouched = area.outbox.enqueue(other.id, event, renderEvent(event), future);
    const pending = area.outbox.markDigest(channel.id, f.emit({ type: "test", subject: "pending" }));
    const sent = area.outbox.enqueue(channel.id, f.emit({ type: "test", subject: "sent" }), renderEvent(event), future);
    const failed = area.outbox.enqueue(channel.id, f.emit({ type: "test", subject: "failed" }), renderEvent(event), future);
    f.db.execute("UPDATE outbox SET status = 'sent', sent_at = ?, next_attempt_at = NULL WHERE id = ?", [f.clock.now().toISOString(), sent.id]);
    f.db.execute("UPDATE outbox SET status = 'failed', next_attempt_at = NULL WHERE id = ?", [failed.id]);
    for (const row of rows) f.db.execute("UPDATE outbox SET attempts = 7, last_error = 'Safe failure' WHERE id = ?", [row.id]);
    const sentBefore = area.outbox.get(sent.id), failedBefore = area.outbox.get(failed.id);
    await settle(); expect(delivered).toHaveLength(0);
    area.channels.patch(channel.id, { name: "Renamed" }); await settle();
    expect(rows.map((row) => area.outbox.get(row.id).nextAttemptAt)).toEqual([future.toISOString(), future.toISOString()]);
    const replacement = `987654321:${"z".repeat(35)}`;
    const patch = field === "secret" ? { secret: replacement } : { config: { chatId: "54321", threadId: null } };
    let wakes = 0; const unsubscribe = area.outbox.subscribe(() => { wakes++; });
    area.channels.patch(channel.id, patch);
    expect(wakes).toBe(1); unsubscribe();
    for (const row of rows) expect(area.outbox.get(row.id)).toMatchObject({ status: "queued", attempts: 7, lastError: "Safe failure", nextAttemptAt: f.clock.now().toISOString() });
    expect(area.outbox.get(pending.id)).toMatchObject({ attempts: 0, nextAttemptAt: f.clock.now().toISOString() });
    expect(area.outbox.get(untouched.id)).toEqual(untouched);
    expect(area.outbox.get(sent.id)).toEqual(sentBefore); expect(area.outbox.get(failed.id)).toEqual(failedBefore);
    await settle(); expect(delivered).toEqual(Array.from({ length: 2 }, () => ({
      secret: field === "secret" ? replacement : botToken, chatId: field === "config" ? "54321" : "12345",
    })));
    for (const row of rows) expect(area.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 8 });
  } finally { await area.stop(); f.cleanup(); }
});

test("channel credential update rolls back its queue scheduling and does not wake delivery when auditing fails", async () => {
  const f = notifyFixture();
  const area = createNotifyArea({ ...f, now: f.clock.now, zone: "UTC", deliver: () => Promise.resolve() });
  try {
    const channel = area.channels.create(telegramInput), event = f.emit({ type: "test" });
    const row = area.outbox.enqueue(channel.id, event, renderEvent(event), new Date("2026-10-30T01:00:00.000Z"));
    await settle(); let wakes = 0; area.outbox.subscribe(() => { wakes++; });
    expect(() => area.channels.patch(channel.id, { secret: `987654321:${"z".repeat(35)}` }, () => { throw new Error("Audit unavailable"); })).toThrow("Audit unavailable");
    expect(area.channels.secret(channel.id)).toBe(botToken); expect(area.outbox.get(row.id)).toEqual(row); expect(wakes).toBe(0);
  } finally { await area.stop(); f.cleanup(); }
});

test("test-send times out after 25 seconds, records its result, and stop aborts the in-flight attempt", async () => {
  const f = notifyFixture();
  const area = createNotifyArea({ ...f, now: f.clock.now, deliver: () => new Promise(() => {}), zone: "UTC" });
  try {
    const channel = area.channels.create(telegramInput); let complete = false;
    const pending = area.test(channel.id).then((result) => { complete = true; return result; });
    await f.clock.advance(24999); expect(complete).toBe(false);
    await f.clock.advance(1); expect(await pending).toMatchObject({ ok: false, error: "Notification test timed out", durationMs: 25000 });
    expect(area.channels.get(channel.id)).toMatchObject({ lastTestOk: false, lastTestAt: "2026-10-30T00:00:25.000Z" });
    await area.sender.stop(1);
  } finally { await area.stop(); f.cleanup(); }
});
