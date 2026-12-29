import { expect, test } from "bun:test";
import { createDigests } from "./digest";
import { createRouting } from "./routing";
import { createSender } from "./sender";
import { notifyFixture, telegramInput, settle } from "./testing";
import { MessagePayloadSchema } from "./outbox";

test("digest timer assembles pending release/advisory/WAF/data/source events once, with 0–15 minute local jitter", async () => {
  const f = notifyFixture("2026-10-29T23:00:00.000Z");
  const options = { ...f, renderOptions: () => ({}), zone: "Asia/Taipei" };
  const channel = f.channels.create(telegramInput);
  const route = createRouting({ ...f, now: f.clock.now, settings: () => f.settings.read().notifications, renderOptions: () => ({}) });
  const unsubscribe = f.events.subscribe(route);
  let digests = createDigests(options);
  const sent: string[] = [];
  const sender = createSender({ ...f, deliver: (_channel, _secret, payload) => { sent.push(payload.rendered.text); return Promise.resolve(); } });
  try {
    expect(digests.assemble(channel.id)).toBeNull(); expect(f.db.query("SELECT * FROM digests")).toHaveLength(0);
    for (const type of ["release_available", "advisory", "waf_digest", "data_update_applied", "source_failed"] as const)
      f.emit({ type, severity: "medium", title: `${type} <hostile>`, subject: type });
    expect(f.outbox.list({}).total).toBe(5);
    const next = Date.parse(digests.nextAt()!);
    expect(next).toBeGreaterThanOrEqual(Date.parse("2026-10-30T00:00:00Z")); expect(next).toBeLessThanOrEqual(Date.parse("2026-10-30T00:15:00Z"));
    digests.stop(); digests = createDigests(options); expect(Date.parse(digests.nextAt()!)).toBe(next);
    await f.clock.advance(next - f.clock.now().getTime() - 1); expect(sent).toHaveLength(0);
    await f.clock.advance(1); expect(sent).toHaveLength(1);
    expect(sent[0]).toContain("新版本"); expect(sent[0]).toContain("安全公告"); expect(sent[0]).toContain("WAF 摘要");
    const records = f.db.query<{ event_ids: string; period_end: string }>("SELECT * FROM digests");
    expect(records).toHaveLength(1); expect(JSON.parse(records[0]!.event_ids)).toHaveLength(5);
    const delivery = f.db.query<{ payload: string }>("SELECT payload FROM outbox WHERE json_extract(payload, '$.kind') = 'message'")[0];
    expect(MessagePayloadSchema.parse(JSON.parse(delivery!.payload) as unknown).rendered.html).toContain("&lt;hostile&gt;");
    expect(f.outbox.list({ status: "sent" }).total).toBe(6);
    const repeated = f.events.list({ type: "release_available", page: 1, perPage: 50 }).items[0]!;
    route(repeated, true); expect(f.outbox.list({}).total).toBe(6); expect(digests.assemble(channel.id)).toBeNull();
    await f.clock.advance(86400000); expect(sent).toHaveLength(1); expect(f.db.query("SELECT * FROM digests")).toHaveLength(1);
    f.emit({ type: "source_recovered", severity: "medium", title: "New pending item" });
    await f.clock.advance(86400000); expect(sent).toHaveLength(2); expect(f.db.query("SELECT * FROM digests")).toHaveLength(2);
  } finally { unsubscribe(); digests.stop(); await sender.stop(); f.cleanup(); }
});

test("digest failures retain all members and manual retry delivers only the one aggregate", async () => {
  const f = notifyFixture(); let broken = true; let calls = 0;
  const channel = f.channels.create(telegramInput);
  const digest = createDigests({ ...f, renderOptions: () => ({}), zone: "UTC" });
  const sender = createSender({ ...f, deliver: () => { calls++; return broken ? Promise.reject(new Error("private")) : Promise.resolve(); } });
  try {
    const event = f.emit({ type: "release_available" }); const member = f.outbox.markDigest(channel.id, event);
    const root = digest.assemble(channel.id); expect(root).not.toBeNull(); await settle();
    expect(f.outbox.get(member.id)).toMatchObject({ status: "queued", attempts: 1, lastError: "Notification delivery failed" });
    f.db.execute("UPDATE outbox SET attempts = 20 WHERE id = ?", [root!.id]); f.outbox.failed(root!.id, new Error("private"));
    expect(f.outbox.get(member.id).status).toBe("failed");
    broken = false; f.outbox.retry(member.id); await settle(); expect(calls).toBe(2);
    expect(f.outbox.get(member.id)).toMatchObject({ status: "sent", attempts: 1 });
    expect(f.outbox.get(root!.id)).toMatchObject({ status: "sent", attempts: 1 });
  } finally { digest.stop(); await sender.stop(); f.cleanup(); }
});

test("retrying a queued digest member expedites only its aggregate and keeps every attempt counter", async () => {
  const f = notifyFixture(); let broken = true, calls = 0;
  const channel = f.channels.create(telegramInput);
  const digest = createDigests({ ...f, renderOptions: () => ({}), zone: "UTC" });
  const sender = createSender({ ...f, deliver: () => { calls++; return broken ? Promise.reject(new Error("private")) : Promise.resolve(); } });
  try {
    const member = f.outbox.markDigest(channel.id, f.emit({ type: "release_available" }));
    const root = digest.assemble(channel.id)!; await settle();
    expect(f.outbox.get(root.id)).toMatchObject({ status: "queued", attempts: 1 });
    const payload = f.outbox.stored(root.id).payload;
    broken = false;
    expect(f.outbox.retry(member.id)).toMatchObject({ status: "queued", attempts: 1, nextAttemptAt: f.clock.now().toISOString() });
    expect(f.outbox.get(root.id)).toMatchObject({ attempts: 1, nextAttemptAt: f.clock.now().toISOString() });
    expect(f.outbox.stored(root.id).payload).toBe(payload);
    await settle(); expect(calls).toBe(2);
    for (const row of [member, root]) expect(f.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 2 });
  } finally { digest.stop(); await sender.stop(); f.cleanup(); }
});
