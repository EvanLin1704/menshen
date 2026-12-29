import { expect, test } from "bun:test";
import { ChannelSchema, ChannelsSchema, ChannelTestResultSchema, EventPageSchema, NotificationsStatusSchema, OutboxPageSchema, OutboxRowSchema, z } from "@npc/shared";
import { securityFixture } from "../security/testing";
import { botToken, telegramInput, emailInput, settle } from "./testing";
import { renderEvent } from "./render";

test("wired channels CRUD seals secrets with row AAD, preserves/replaces/clears, and validates merged kind/config", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin();
    const response = await admin.request("/notifications/channels", "POST", telegramInput); expect(response.status).toBe(201);
    const channel = ChannelSchema.parse(await response.json()); expect(channel.hasSecret).toBe(true);
    const base = `/notifications/channels/${channel.id}`;
    const sealed = () => z.object({ secret_enc: z.string().nullable() }).parse(f.db.query("SELECT secret_enc FROM notification_channels WHERE id = ?", [channel.id])[0]).secret_enc;
    const encrypted = sealed(); expect(encrypted).not.toContain(botToken); expect(encrypted).toMatch(/^v1\./);
    expect(f.areas.notify.channels.secret(channel.id)).toBe(botToken);
    expect((await admin.request(base, "PATCH", { name: "Renamed" })).status).toBe(200); expect(sealed()).toBe(encrypted);
    for (const patch of [{ kind: "email" }, { quietFrom: 10 }, { config: emailInput.config }, { secret: "wrong-format" }, { secret: null },
      { enabled: true, secret: null }, { secretEnc: "bad" }, {}]) expect((await admin.request(base, "PATCH", patch)).status).toBe(422);
    expect((await admin.request(base, "PATCH", { enabled: false, secret: null, quietFrom: 1320, quietTo: 420 })).status).toBe(200);
    expect(sealed()).toBeNull(); expect((await admin.request(base, "PATCH", { enabled: true })).status).toBe(422);
    const replacement = `987654321:${"z".repeat(35)}`;
    expect((await admin.request(base, "PATCH", { enabled: true, secret: replacement })).status).toBe(200);
    expect(f.areas.notify.channels.secret(channel.id)).toBe(replacement);
    const mail = ChannelSchema.parse(await (await admin.request("/notifications/channels", "POST", emailInput)).json());
    expect((await admin.request(`/notifications/channels/${mail.id}`, "PATCH", { config: telegramInput.config })).status).toBe(422);
    if (emailInput.kind !== "email") throw new Error("Fixture");
    expect((await admin.request(`/notifications/channels/${mail.id}`, "PATCH", { config: { ...emailInput.config, port: 465 } })).status).toBe(422);
    const relay = { ...emailInput, config: { ...emailInput.config, username: null } }; delete relay.secret;
    expect((await admin.request("/notifications/channels", "POST", relay)).status).toBe(201);
    const authWithoutSecret = { ...emailInput }; delete authWithoutSecret.secret;
    expect((await admin.request("/notifications/channels", "POST", authWithoutSecret)).status).toBe(422);
    expect((await admin.request("/notifications/channels", "POST", { ...telegramInput, threshold: undefined })).status).toBe(422);
    const reads = JSON.stringify(await (await admin.request("/notifications/channels")).json());
    for (const secret of [botToken, replacement, emailInput.secret!, encrypted!]) expect(reads + f.lines.join("\n") + JSON.stringify(f.db.query("SELECT * FROM audit_log"))).not.toContain(secret);
    expect(ChannelsSchema.parse(JSON.parse(reads) as unknown).items).toHaveLength(3);
    expect((await admin.request(base)).status).toBe(200); expect((await admin.request(base, "DELETE")).status).toBe(204);
    expect((await admin.request(base)).status).toBe(404); expect((await admin.request(base, "DELETE")).status).toBe(404);
    expect((await admin.request("/notifications/channels/0")).status).toBe(422);
    const malformed = await f.app.request("/api/v1/notifications/channels", { method: "POST", headers: { Cookie: `npc_session=${"x".repeat(10)}`, "Content-Type": "application/json" }, body: "{" });
    expect(malformed.status).toBe(401);
    const actions = f.db.query<{ action: string }>("SELECT action FROM audit_log").map((row) => row.action);
    for (const action of ["notifications.channels.create", "notifications.channels.update", "notifications.channels.delete"]) expect(actions).toContain(action);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test.each(["secret", "config"] as const)("PATCH channel %s immediately retries the queued backlog using the updated channel", async (field) => {
  const requests: { url: string; body: unknown }[] = [];
  const f = await securityFixture((url, init) => {
    requests.push({ url, body: JSON.parse(z.string().parse(init?.body)) as unknown });
    return Promise.resolve(Response.json({ ok: true }));
  });
  try {
    const admin = await f.admin();
    const channel = ChannelSchema.parse(await (await admin.request("/notifications/channels", "POST", telegramInput)).json());
    const event = f.areas.notify.events.emit({ type: "test", severity: "critical", title: "Backlog fixture" });
    const row = f.areas.notify.outbox.enqueue(channel.id, event, renderEvent(event), new Date(f.now().getTime() + 3600000));
    f.db.execute("UPDATE outbox SET attempts = 7 WHERE id = ?", [row.id]);
    await settle(); expect(requests).toHaveLength(0);
    const replacement = `987654321:${"z".repeat(35)}`;
    const response = await admin.request(`/notifications/channels/${channel.id}`, "PATCH", field === "secret" ? { secret: replacement } : { config: { chatId: "54321", threadId: null } });
    expect(response.status).toBe(200); await settle();
    expect(requests).toHaveLength(1);
    expect(requests[0]).toMatchObject({ url: `https://api.telegram.org/bot${field === "secret" ? replacement : botToken}/sendMessage`,
      body: { chat_id: field === "config" ? "54321" : "12345" } });
    expect(f.areas.notify.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 8 });
    const audit = JSON.stringify(f.db.query("SELECT * FROM audit_log WHERE action = 'notifications.channels.update'"));
    expect(audit).not.toContain(replacement); expect(audit).not.toContain(botToken);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("POST retry expedites a queued row, audits it, preserves attempts and still rejects a sent row with 409", async () => {
  let sends = 0;
  const f = await securityFixture(() => { sends++; return Promise.resolve(Response.json({ ok: true })); });
  try {
    const admin = await f.admin();
    const channel = f.areas.notify.channels.create(telegramInput);
    const event = f.areas.notify.events.emit({ type: "test", severity: "critical", title: "Queued retry fixture" });
    const row = f.areas.notify.outbox.enqueue(channel.id, event, renderEvent(event), new Date(f.now().getTime() + 3600000));
    f.db.execute("UPDATE outbox SET attempts = 7 WHERE id = ?", [row.id]);
    await settle(); expect(sends).toBe(0);
    const response = await admin.request(`/notifications/outbox/${row.id}/retry`, "POST"); expect(response.status).toBe(200);
    expect(OutboxRowSchema.parse(await response.json())).toMatchObject({ status: "queued", attempts: 7, nextAttemptAt: f.now().toISOString() });
    await settle(); expect(sends).toBe(1); expect(f.areas.notify.outbox.get(row.id)).toMatchObject({ status: "sent", attempts: 8 });
    const before = f.areas.notify.outbox.get(row.id);
    const refused = await admin.request(`/notifications/outbox/${row.id}/retry`, "POST"); expect(refused.status).toBe(409);
    expect(f.areas.notify.outbox.get(row.id)).toEqual(before);
    const audits = f.db.query<{ action: string; diff: string }>("SELECT action, diff FROM audit_log WHERE action = 'notifications.outbox.retry'");
    expect(audits).toHaveLength(1);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("wired test-send bypasses disabled/routing/quiet/threshold and targets only that channel; failures are safe", async () => {
  let sends = 0; let fail = false;
  const f = await securityFixture(() => { sends++; return Promise.resolve(Response.json(fail ? { ok: false, description: botToken } : { ok: true })); });
  try {
    const admin = await f.admin();
    const allOff = Object.fromEntries(Object.keys(telegramInput.routing).map((key) => [key, "off"]));
    const create = async (chatId: string) => ChannelSchema.parse(await (await admin.request("/notifications/channels", "POST", {
      ...telegramInput, enabled: false, threshold: "critical", quietFrom: 0, quietTo: 1439, routing: allOff, config: { chatId, threadId: null },
    })).json());
    const a = await create("1"), b = await create("2");
    const success = await admin.request(`/notifications/channels/${a.id}/test`, "POST"); expect(success.status).toBe(200);
    expect(ChannelTestResultSchema.parse(await success.json())).toMatchObject({ ok: true, error: null }); expect(sends).toBe(1);
    expect(f.db.query("SELECT * FROM outbox WHERE channel_id = ?", [b.id])).toHaveLength(0);
    fail = true;
    const failure = await admin.request(`/notifications/channels/${b.id}/test`, "POST"); expect(failure.status).toBe(200);
    expect(ChannelTestResultSchema.parse(await failure.json())).toMatchObject({ ok: false, error: "Telegram rejected the message" }); expect(sends).toBe(2);
    expect(ChannelSchema.parse(await (await admin.request(`/notifications/channels/${a.id}`)).json()).lastTestOk).toBe(true);
    expect(ChannelSchema.parse(await (await admin.request(`/notifications/channels/${b.id}`)).json()).lastTestOk).toBe(false);
    const deliveries = OutboxPageSchema.parse(await (await admin.request("/notifications/outbox?status=queued")).json());
    const row = deliveries.items[0]!; expect(row.lastError).not.toContain(botToken);
    f.db.execute("UPDATE outbox SET status = 'failed' WHERE id = ?", [row.id]);
    expect(OutboxRowSchema.parse(await (await admin.request(`/notifications/outbox/${row.id}/retry`, "POST")).json()).status).toBe("queued");
    expect((await admin.request("/notifications/outbox/999/retry", "POST")).status).toBe(404);
    const events = EventPageSchema.parse(await (await admin.request("/notifications/events?type=test&severity=critical&perPage=1")).json());
    expect(events.total).toBe(2); expect(events.items).toHaveLength(1);
    expect(NotificationsStatusSchema.parse(await (await admin.request("/notifications/status")).json())).toMatchObject({ channelsEnabled: 0, channelsTotal: 2 });
    const safe = JSON.stringify(await (await admin.request("/notifications/outbox")).json());
    for (const field of ["payload", "dedupe_key", botToken]) expect(safe).not.toContain(field);
    const actions = f.db.query<{ action: string }>("SELECT action FROM audit_log").map((row) => row.action);
    expect(actions.filter((action) => action === "notifications.channels.test")).toHaveLength(2); expect(actions).toContain("notifications.outbox.retry");
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("wired notification routes enforce auth/roles/CSRF, reject filters with 422, and roll back failed audit writes", async () => {
  const f = await securityFixture();
  try {
    const admin = await f.admin(); const channel = ChannelSchema.parse(await (await admin.request("/notifications/channels", "POST", telegramInput)).json());
    for (const role of ["viewer", "operator"]) await admin.request("/users", "POST", { email: `${role}@example.test`, name: role, password: "test-password-123456", role });
    const routes = [["GET", "/notifications/channels"], ["GET", `/notifications/channels/${channel.id}`], ["POST", "/notifications/channels"],
      ["PATCH", `/notifications/channels/${channel.id}`], ["DELETE", `/notifications/channels/${channel.id}`], ["POST", `/notifications/channels/${channel.id}/test`],
      ["GET", "/notifications/events"], ["GET", "/notifications/outbox"], ["POST", "/notifications/outbox/1/retry"], ["GET", "/notifications/status"]] as const;
    for (const [method, path] of routes) expect((await f.raw(path, method)).status).toBe(401);
    for (const role of ["viewer", "operator"]) {
      const identity = await f.identity(`${role}@example.test`);
      for (const [method, path] of routes) expect((await identity.request(path, method)).status).toBe(method === "GET" ? 200 : 403);
    }
    const token = z.object({ token: z.string() }).parse(await (await admin.request("/api-tokens", "POST", { name: "Read", scopes: ["read"], expiresAt: "2026-11-01T00:00:00Z" })).json()).token;
    expect((await f.raw("/notifications/channels", "POST", telegramInput, { Authorization: `Bearer ${token}` })).status).toBe(403);
    expect((await f.raw("/notifications/channels", "GET", undefined, { Authorization: `Bearer ${token}` })).status).toBe(200);
    for (const path of ["/notifications/status?x=1", "/notifications/channels?x=1", "/notifications/events?severity=wat", "/notifications/events?type=test&type=advisory",
      "/notifications/events?x=1", "/notifications/events?from=2026-11-01T00:00:00Z&to=2026-10-30T00:00:00Z", "/notifications/outbox?channelId=0"]) expect((await admin.request(path)).status).toBe(422);
    const login = await f.raw("/auth/login", "POST", { email: "admin@example.test", password: "test-password-123456" });
    const cookie = login.headers.get("Set-Cookie")?.split(";")[0] ?? "";
    expect((await f.raw(`/notifications/channels/${channel.id}/test`, "POST", undefined, { Cookie: cookie })).status).toBe(403);
    const malformed = await f.app.request("/api/v1/notifications/channels", { method: "POST", headers: { Cookie: cookie, "X-CSRF-Token": z.object({ session: z.object({ csrfToken: z.string() }) }).parse(await login.json()).session.csrfToken,
      "Content-Type": "application/json" }, body: "{" });
    expect(malformed.status).toBe(400);
    f.db.execute("CREATE TRIGGER reject_notify_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'private-secret'); END");
    expect((await admin.request(`/notifications/channels/${channel.id}`, "PATCH", { name: "Changed" })).status).toBe(500);
    expect(f.areas.notify.channels.get(channel.id).name).toBe(telegramInput.name);
    expect((await admin.request("/notifications/channels", "POST", telegramInput)).status).toBe(500);
    expect(f.areas.notify.channels.list().items).toHaveLength(1);
    expect((await admin.request(`/notifications/channels/${channel.id}`, "DELETE")).status).toBe(500); expect(f.areas.notify.channels.list().items).toHaveLength(1);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});

test("wired app delivers fresh bus events, defers quiet-hour events and dedupes repeated conditions", async () => {
  const payloads: string[] = [];
  const f = await securityFixture((_url, init) => { payloads.push(z.string().parse(init?.body)); return Promise.resolve(Response.json({ ok: true })); });
  try {
    const admin = await f.admin();
    const channel = ChannelSchema.parse(await (await admin.request("/notifications/channels", "POST", {
      ...telegramInput, threshold: "high", quietFrom: 0, quietTo: 1439,
    })).json());
    for (const severity of ["high", "critical"] as const) for (let i = 0; i < 2; i++) f.areas.notify.events.emit({
      type: "config_drift", severity, title: "<unsafe> configuration drift", subject: severity,
    });
    await settle(); expect(payloads).toHaveLength(1); expect(payloads[0]).toContain("&lt;unsafe&gt;");
    const deliveries = OutboxPageSchema.parse(await (await admin.request(`/notifications/outbox?channelId=${channel.id}`)).json());
    expect(deliveries.total).toBe(2); const deferred = deliveries.items.find((item) => item.status === "queued")!;
    expect(Date.parse(deferred.nextAttemptAt!)).toBeGreaterThan(f.now().getTime());
    f.advance(Date.parse(deferred.nextAttemptAt!) - f.now().getTime()); f.areas.notify.outbox.wake(); await settle();
    expect(payloads).toHaveLength(2);
    const events = EventPageSchema.parse(await (await admin.request("/notifications/events?type=config_drift")).json());
    expect(events.total).toBe(2); expect(events.items.every((event) => event.occurrences === 2)).toBe(true);
  } finally { await f.areas.notify.stop(); f.cleanup(); }
});
