import { expect, test } from "bun:test";
import { EventTypeSchema } from "@npc/shared";
import type { Event, Language } from "@npc/shared";
import { eventText, languages, eventTypeLabel, severityLabel } from "@npc/shared";
import { configApplyFailed, configDrift, configRolledBack, createSupervisorRestart, certificateExpiring, certificateRenewalFailed, integrityCheckFailed, loginFailedBurst, loginNewAdminIp, secondFactorDisabled, wafDigest } from "../events/emitters";
import { renderEvent, renderDigest } from "./render";
import { telegramChunks } from "./senders/telegram";
import { createNotifyArea } from "./area";
import { notifyFixture, telegramInput } from "./testing";
import { MessagePayloadSchema } from "./outbox";

const eventSamples = {
  advisory: { id: "CVE-2026-1234", component: "nginx", summary: "Upstream advisory <hostile>& 中文", version: "1.30.6", fixedVersion: "1.30.7" },
  release_available: { component: "nginx", version: "1.30.7", currentVersion: "1.30.6", url: "https://example.test/release" },
  hub_rules_updated: { count: 2, added: 1, changed: ["crowdsecurity/rule-a", "crowdsecurity/rule-b"], cveRules: ["crowdsecurity/rule-a"] },
  certificate_renewal_failed: { certificateId: 3, name: "網站憑證", domainNames: ["example.test"], error: "ACME error <hostile>&" },
  certificate_expiring: { certificateId: 3, name: "網站憑證", domainNames: ["example.test"], daysLeft: 2.1 },
  config_apply_failed: { generation: 7, trigger: "proxy_hosts.update", error: "nginx -t failed" },
  config_rolled_back: { generation: 7, trigger: "proxy_hosts.update", error: "reload failed" },
  config_drift: { files: ["http/proxy-1.conf"], total: 1 },
  supervisor_restart: { process: "crowdsec", exitCode: 1, restarts: 3, crashLoop: true },
  waf_digest: { blocksPerHost: [{ host: "example.test", blocks: 12 }], topBannedSources: [{ source: "192.0.2.1", decisions: 2 }], newDecisions: 2 },
  login_failed_burst: { email: "admin@example.test", address: "192.0.2.1" },
  login_new_admin_ip: { userId: 1, email: "admin@example.test", address: "192.0.2.1" },
  second_factor_disabled: { userId: 1, email: "admin@example.test" },
  integrity_check_failed: { result: "database page 3 failed" },
  source_failed: { source: "github.nginx", error: "HTTP 401 from the source" },
  source_recovered: { source: "github.nginx" },
  data_update_applied: { item: "geoip", outcome: "applied", edition: "2026-11" },
  data_update_rolled_back: { item: "geoip", outcome: "rolled_back", reason: "Automatic update failed" },
  host_down: { kind: "proxy", hostId: 1, name: "shop.example", target: "http://10.0.0.5:3000/<hostile>", error: "refused", httpStatus: null, failures: 3 },
  host_recovered: { kind: "stream", hostId: 2, name: "3306", target: "10.0.0.6:3306", downSeconds: 754 },
  test: { channelId: 1 },
} satisfies Record<Event["type"], Record<string, unknown>>;
const pick = (lang: Language, zh: string, en: string, ja: string) => lang === "zh-TW" ? zh : lang === "ja" ? ja : en;

const event: Event = { id: 1, type: "test", severity: "high", key: "test", title: "Stored English title", body: "Stored English body", data: {},
  occurrences: 1, delivery: "immediate", createdAt: "2026-11-02T00:00:00.000Z", lastSeenAt: "2026-11-02T00:00:00.000Z" };
for (const type of EventTypeSchema.options) for (const lang of languages) test(`render ${type} in ${lang} from structured data`, () => {
  // eslint-disable-next-line security/detect-object-injection -- Closed event schema enum.
  const input = { ...event, type, data: eventSamples[type] };
  const translated = eventText(type, input.data, lang);
  const rendered = renderEvent(input, { language: lang, adminHost: "admin.example.test" });
  expect(rendered.subject).toBe(`[npc] ${severityLabel("high", lang)} ${translated.title}`);
  expect(rendered.text).toContain(eventTypeLabel(type, lang)); expect(rendered.text).toContain(translated.body);
  expect(rendered.html).not.toContain("<hostile>"); expect(rendered.text).not.toContain("Stored English");
  expect(rendered.html).toContain(pick(lang, "在 npc 開啟", "Open in npc", "npc で開く"));
});

test("a down and a recovered message in Japanese", () => {
  const options = { language: "ja", adminHost: "admin.example.test" } as const;
  const down = renderEvent({ ...event, type: "host_down", data: { ...eventSamples.host_down, target: "http://10.0.0.5:3000/" } }, options);
  expect(down.subject).toBe("[npc] 高 shop.example が正常に応答していません");
  expect(down.text).toBe("サービスの異常 (高)\nshop.example が正常に応答していません\nヘルスチェックに 3 回連続で失敗しました：接続が拒否されました（サービスが起動していない可能性があります）。\n確認先：http://10.0.0.5:3000/\nnpc で開く: https://admin.example.test/hosts/proxy");
  const recovered = renderEvent({ ...event, type: "host_recovered", severity: "low", data: eventSamples.host_recovered }, options);
  expect(recovered.subject).toBe("[npc] 低 ストリームのポート 3306 が復旧しました");
  expect(recovered.text).toBe("サービスの復旧 (低)\nストリームのポート 3306 が復旧しました\n停止時間は 12 分でした。\n確認先：10.0.0.6:3306\nnpc で開く: https://admin.example.test/hosts/streams");
});

test("Chinese and hostile dynamic text are escaped, bounded and chunked without losing Unicode", () => {
  const email = '使用者<script>&"\'😀@example.test';
  const rendered = renderEvent({ ...event, type: "login_new_admin_ip", data: { email, address: "<img src=x>" } });
  expect(rendered.subject).toContain("管理員"); expect(rendered.text).toContain(email);
  expect(rendered.html).toContain("使用者&lt;script&gt;&amp;&quot;&#39;😀"); expect(rendered.html).toContain("&lt;img src=x&gt;");
  expect(rendered.html).not.toContain("<script>"); expect(rendered.html).not.toContain("<img");
  const html = renderDigest(Array.from({ length: 21 }, () => ({ ...event, type: "login_new_admin_ip", data: { email: email.repeat(100), address: "192.0.2.1" } }))).html;
  const chunks = telegramChunks(html);
  expect(chunks.length).toBeGreaterThan(1);
  for (const chunk of chunks) { expect(chunk.length).toBeLessThanOrEqual(4096); expect(chunk).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u); }
  expect(chunks.map((chunk) => chunk.replace(/<[^>]*>/g, "")).join("")).toBe(html.replace(/<[^>]*>/g, ""));
});

test("actual emitter data localizes all operational event families without changing stored English text", () => {
  const cert = { id: 3, name: "Site certificate", domainNames: ["example.test"] }, user = { id: 1, email: "admin@example.test" };
  const emitted = [configApplyFailed(7, "test", "diagnostic"), configRolledBack(null, "test", "diagnostic"), configDrift(["http/proxy-1.conf"]),
    createSupervisorRestart()("nginx", null, 1), certificateExpiring(cert, 3), certificateRenewalFailed(cert, "ACME diagnostic"),
    loginFailedBurst(user.email, "192.0.2.1"), loginNewAdminIp(user, "192.0.2.1"), secondFactorDisabled(user), integrityCheckFailed("diagnostic"),
    wafDigest({ since: event.createdAt, until: event.createdAt, blocksPerHost: [], topBannedSources: [], newDecisions: 0, truncated: false, totalAlerts: 0 })];
  for (const input of emitted) {
    const rendered = renderEvent({ ...event, ...input, body: input.body ?? "", data: input.data ?? {} });
    expect(rendered.subject).toMatch(/\p{Script=Han}/u); expect(rendered.subject).not.toContain(input.title);
  }
});

test("legacy events fall back to stored English; diagnostic and feed text remain as received", () => {
  expect(renderEvent({ ...event, type: "advisory" }).subject).toBe("[npc] 高 Stored English title");
  expect(renderEvent({ ...event, type: "advisory" }).text).toContain(event.body);
  const input = { ...event, type: "advisory" as const, data: eventSamples.advisory };
  for (const lang of languages) expect(renderEvent(input, { language: lang }).text).toContain(eventSamples.advisory.summary);
});

for (const lang of languages) test(`digest counts, overflow and contents in ${lang}`, () => {
  const events = Array.from({ length: 22 }, (_, index) => ({ ...event, type: "release_available" as const, severity: index === 21 ? "critical" as const : "low" as const, data: eventSamples.release_available }));
  const rendered = renderDigest(events, { language: lang });
  expect(rendered.subject).toBe(pick(lang, "[npc] 嚴重 每日通知摘要", "[npc] critical Daily notification digest", "[npc] 緊急 通知の日次ダイジェスト"));
  expect(rendered.text).toContain(pick(lang, "新版本: 22", "Release available: 22", "新しいバージョン: 22"));
  expect(rendered.text).toContain(pick(lang, "另有 2 筆事件", "2 more events", "ほかに 2 件のイベントがあります"));
  expect(rendered.html.match(/<code>nginx /g)).toHaveLength(20);
  expect(rendered.text).not.toContain("Stored English");
});

test("settings language drives test-send, forced immediate events and digest assembly on the real notification area", async () => {
  const f = notifyFixture(), sent: string[] = [];
  const area = createNotifyArea({ ...f, now: f.clock.now, publicUrl: "https://admin.example.test", deliver: (_channel, _secret, payload) => { sent.push(payload.rendered.subject); return Promise.resolve(); } });
  const channel = area.channels.create(telegramInput);
  const latest = () => {
    const row = f.db.query<{ payload: string }>("SELECT payload FROM outbox WHERE json_extract(payload, '$.kind') = 'message' ORDER BY id DESC LIMIT 1")[0]!;
    return MessagePayloadSchema.parse(JSON.parse(row.payload) as unknown).rendered;
  };
  try {
    expect((await area.test(channel.id)).ok).toBe(true); expect(latest().subject).toContain("通知管道測試");
    f.events.emit({ type: "login_new_admin_ip", severity: "high", title: "Admin login from a new address", data: eventSamples.login_new_admin_ip });
    expect(latest().subject).toContain("管理員從新位址登入");
    f.events.emit({ type: "release_available", severity: "low", title: "nginx release", subject: "zh", data: eventSamples.release_available });
    expect(area.digests.assemble(channel.id)).not.toBeNull(); expect(latest().subject).toContain("每日通知摘要");
    f.settings.patch({ general: { language: "en" } }, () => {});
    expect((await area.test(channel.id)).ok).toBe(true); expect(latest().subject).toContain("Notification channel test");
    f.events.emit({ type: "login_new_admin_ip", severity: "high", title: "Admin login from a new address", subject: "en", data: eventSamples.login_new_admin_ip });
    expect(latest().subject).toContain("New administrator address");
    f.events.emit({ type: "release_available", severity: "low", title: "nginx release", subject: "en", data: eventSamples.release_available });
    expect(area.digests.assemble(channel.id)).not.toBeNull(); expect(latest().subject).toContain("Daily notification digest");
    f.settings.patch({ general: { language: "ja" } }, () => {});
    expect((await area.test(channel.id)).ok).toBe(true); expect(latest().subject).toContain("通知チャネルのテスト");
    f.events.emit({ type: "login_new_admin_ip", severity: "high", title: "Admin login from a new address", subject: "ja", data: eventSamples.login_new_admin_ip });
    expect(latest().subject).toContain("新しいアドレスからの管理者サインイン");
    f.events.emit({ type: "release_available", severity: "low", title: "nginx release", subject: "ja", data: eventSamples.release_available });
    expect(area.digests.assemble(channel.id)).not.toBeNull(); expect(latest().subject).toContain("通知の日次ダイジェスト");
    expect(sent.length).toBeGreaterThanOrEqual(2);
  } finally { await area.stop(); f.cleanup(); }
});
