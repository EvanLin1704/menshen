/* eslint-disable security/detect-object-injection -- Tests index catalog fixtures only with the closed EventType enum. */
import { expect, test } from "bun:test";
import { EventTypeSchema, OutboxStatusSchema } from "../notifications";
import { AdvisoryStatusSchema, SeveritySchema } from "../intel";
import { SecurityAuditActionSchema } from "../security";
import { choose } from "./language";
import type { Texts } from "./language";
import { advisoryStatusLabel, auditActions, auditObjectLabel, auditObjectTypes, auditText, eventLabels, eventText, eventTypeLabel, languageNames, languages, notificationText, outboxStatusLabel, severityLabel } from ".";
import { eventSamples } from "./fixtures";

const titles = {
  advisory: ["nginx 安全公告：CVE-2026-1234", "CVE-2026-1234: nginx", "nginx のセキュリティ情報：CVE-2026-1234"],
  release_available: ["nginx 新版本 1.30.7 已推出", "nginx 1.30.7 available", "nginx の新しいバージョン 1.30.7 が公開されました"],
  hub_rules_updated: ["CrowdSec 規則庫已更新", "Hub rules updated", "CrowdSec Hub のルール更新"],
  certificate_renewal_failed: ["憑證續期失敗: 網站憑證", "Certificate renewal failed: 網站憑證", "証明書の更新に失敗: 網站憑證"],
  certificate_expiring: ["憑證即將到期: 網站憑證", "Certificate expiring: 網站憑證", "証明書の期限切れ間近: 網站憑證"],
  config_apply_failed: ["nginx 設定套用失敗", "nginx Configuration apply failed", "nginx 設定の適用に失敗"],
  config_rolled_back: ["nginx 設定已回復", "nginx Configuration rolled back", "nginx 設定をロールバック"],
  config_drift: ["偵測到 nginx 設定被變更", "nginx configuration drift detected", "nginx 設定の変更を検出"],
  supervisor_restart: ["crowdsec 已重新啟動（反覆異常終止）", "crowdsec restarted (crash loop)", "crowdsec が再起動しました（異常終了の繰り返し）"],
  waf_digest: ["每日 WAF／IPS 摘要", "Daily WAF / IPS summary", "WAF / IPS の日次ダイジェスト"],
  login_failed_burst: ["短時間內多次登入失敗", "Failed login burst", "サインイン失敗の多発"],
  login_new_admin_ip: ["管理員從新位址登入", "New administrator address", "新しいアドレスからの管理者サインイン"],
  second_factor_disabled: ["兩步驟驗證已停用", "Second factor disabled", "2 段階認証の無効化"],
  integrity_check_failed: ["資料庫完整性檢查失敗", "Database integrity check failed", "データベースの整合性チェックに失敗"],
  source_failed: ["github.nginx 連續三次檢查失敗", "github.nginx failed three checks", "github.nginx の確認に 3 回連続で失敗しました"],
  source_recovered: ["github.nginx 已恢復", "github.nginx recovered", "github.nginx が復旧しました"],
  data_update_applied: ["GeoIP 自動更新已套用", "Automatic geoip update applied", "GeoIP の自動更新を適用しました"],
  data_update_rolled_back: ["GeoIP 自動更新失敗", "Automatic geoip update failed", "GeoIP の自動更新に失敗しました"],
  host_down: ["shop.example 沒有正常回應", "shop.example is not responding", "shop.example が正常に応答していません"],
  host_recovered: ["串流連接埠 3306 已恢復", "Stream port 3306 is back", "ストリームのポート 3306 が復旧しました"],
  test: ["通知管道測試", "Notification channel test", "通知チャネルのテスト"],
} as const satisfies Record<keyof typeof eventLabels, Texts>;
const japanese = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u, kana = /[\p{Script=Hiragana}\p{Script=Katakana}]/u, english = /^[\x20-\x7e]+$/;
const fallback = { title: "Stored English title", body: "Stored English body" };

test("WAF digest appends the truncation and total notice in every language and preserves existing texts", () => {
  for (const lang of languages) {
    const historical = eventText("waf_digest", eventSamples.waf_digest, lang);
    expect(eventText("waf_digest", { ...eventSamples.waf_digest, truncated: false, totalAlerts: 12 }, lang)).toEqual(historical);
    const truncated = eventText("waf_digest", { ...eventSamples.waf_digest, truncated: true, totalAlerts: 5000 }, lang);
    expect(truncated.body).toStartWith(historical.body);
    expect(truncated.body).toContain(choose(["只依最新的部分告警統計", "newest alerts only", "新しいアラートだけで集計"], lang));
    expect(truncated.body).toContain("5000");
    expect(truncated.body).toContain(choose(["告警數量過多", "Too many alerts", "アラートが多すぎる"], lang));
  }
});

test("audit object catalog covers all writer types and retains unknown types verbatim", () => {
  const types = ["mcp", "user", "users", "api_token", "passkey", "settings", "generation", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams", "access_lists", "access_list_auth", "access_list_clients", "proxy_host_locations", "certificate", "certificates", "dns-credentials", "security", "waf_exclusion", "updates", "notification", "backup"];
  expect([...auditObjectTypes].sort()).toEqual(types.sort());
  for (const type of types) {
    expect(auditObjectLabel(type, "zh-TW")).toMatch(/\p{Script=Han}/u);
    expect(auditObjectLabel(type, "en")).toMatch(/[A-Za-z]/);
    expect(auditObjectLabel(type, "en")).toMatch(english);
    expect(auditObjectLabel(type, "ja")).toMatch(japanese);
  }
  expect(auditObjectLabel("generation", "zh-TW")).toBe("設定版本");
  expect(auditObjectLabel("user", "zh-TW")).toBe("使用者");
  expect(["generation", "user", "proxy_host_locations", "mcp"].map((type) => auditObjectLabel(type, "ja"))).toEqual(["設定バージョン", "ユーザー", "カスタムロケーション", "AI アシスタント"]);
  for (const lang of languages) expect(auditObjectLabel("future.object", lang)).toBe("future.object");
});

test("catalog covers exactly every event type and language with interpolated content", () => {
  expect(Object.keys(eventLabels).sort()).toEqual([...EventTypeSchema.options].sort());
  expect(Object.keys(eventSamples).sort()).toEqual([...EventTypeSchema.options].sort());
  for (const type of EventTypeSchema.options) for (const lang of languages) {
    const text = eventText(type, eventSamples[type], lang, fallback);
    expect(text.title).toBe(choose(titles[type], lang));
    expect(text.body).not.toContain("undefined"); expect(text.body).not.toContain("[object Object]");
    expect(text).not.toEqual(fallback); for (const other of languages) if (other !== lang) expect(text.title).not.toBe(eventTypeLabel(type, other));
    if (!["source_recovered"].includes(type)) expect(text.body.length).toBeGreaterThan(0);
  }
  expect(eventText("advisory", eventSamples.advisory, "zh-TW").body).toBe(eventSamples.advisory.summary);
  expect(eventText("release_available", eventSamples.release_available, "zh-TW").body).toContain("1.30.6");
  expect(eventText("certificate_expiring", eventSamples.certificate_expiring, "zh-TW").body).toContain("3 天");
  expect(eventText("waf_digest", eventSamples.waf_digest, "zh-TW").body).toContain("example.test: 12");
  expect(eventText("waf_digest", eventSamples.waf_digest, "en").body).toContain("192.0.2.1: 2");
  expect(eventText("data_update_applied", eventSamples.data_update_applied, "zh-TW").body).toContain("2026-11");
});

test("Japanese notifications read as whole sentences", () => {
  const body = (type: keyof typeof eventSamples, data: Record<string, unknown> = {}) => eventText(type, { ...eventSamples[type], ...data }, "ja").body;
  expect(body("host_down")).toBe("ヘルスチェックに 3 回連続で失敗しました：HTTP 500 が返されました。\n確認先：http://10.0.0.5:3000/");
  expect(body("host_down", { error: "refused", httpStatus: null })).toBe("ヘルスチェックに 3 回連続で失敗しました：接続が拒否されました（サービスが起動していない可能性があります）。\n確認先：http://10.0.0.5:3000/");
  expect(body("host_recovered")).toBe("停止時間は 12 分でした。\n確認先：10.0.0.6:3306");
  expect(body("release_available")).toBe("このイメージに含まれるバージョンは 1.30.6 です。");
  expect(body("certificate_expiring")).toBe("example.test\n証明書の有効期限はあと 3 日です。");
  expect(body("config_rolled_back", { generation: null })).toBe("設定バージョン：不明、トリガー：proxy_hosts.update\nreload failed");
  expect(body("supervisor_restart")).toBe("crowdsec が終了したため、再起動しました（終了コード：1）。再起動は累計 3 回です。");
  expect(body("waf_digest")).toBe("ブロックリストへの追加：2 件\nホスト別のブロック数：example.test: 12\nブロックの多い送信元：192.0.2.1: 2");
  expect(body("data_update_applied")).toBe("GeoIP のデータを 2026-11 版に更新しました。");
  expect(body("data_update_applied", { item: "cloudflare", edition: undefined })).toBe("信頼するプロキシ（Cloudflare）のデータを更新しました。");
});

test("historical rows missing required structured data fall back to their stored English text in every language", () => {
  for (const type of EventTypeSchema.options.filter((type) => type !== "test")) for (const lang of languages) {
    expect(eventText(type, {}, lang, fallback)).toEqual(fallback);
    expect(eventText(type, {}, lang).title).toBe(eventTypeLabel(type, "en"));
    expect(eventText(type, { ...eventSamples[type], component: null, name: null, generation: {}, files: null, process: null, blocksPerHost: [null], cveRules: null, email: null, result: null, source: null, item: null, kind: null }, lang, fallback)).toEqual(fallback);
  }
});

test("severity, advisory, outbox and notification framing labels exist in every language", () => {
  for (const lang of languages) {
    for (const severity of SeveritySchema.options) expect(severityLabel(severity, lang)).toBeTruthy();
    for (const status of AdvisoryStatusSchema.options) expect(advisoryStatusLabel(status, lang)).toBeTruthy();
    for (const status of OutboxStatusSchema.options) expect(outboxStatusLabel(status, lang)).toBeTruthy();
    expect(notificationText.dailyDigest(lang)).toBe(choose(["每日通知摘要", "Daily notification digest", "通知の日次ダイジェスト"], lang));
    expect(notificationText.count("test", 5, lang)).toContain("5");
    expect(notificationText.more(9, lang)).toContain("9");
  }
  expect(SeveritySchema.options.map((severity) => severityLabel(severity, "ja")).sort()).toEqual(["中", "低", "緊急", "高"].sort());
  expect(OutboxStatusSchema.options.map((status) => outboxStatusLabel(status, "ja")).sort()).toEqual(["失敗", "配信待ち", "配信済み"].sort());
});

test("all security audit enum actions and P1 actions have every language; diffs select public fields only", () => {
  for (const action of SecurityAuditActionSchema.options) expect(auditActions).toContain(action);
  for (const action of ["auth.login", "settings.update", "proxy_hosts.create", "access_lists.update", "nginx.apply"]) expect(auditActions).toContain(action);
  for (const action of auditActions) for (const lang of languages) {
    const text = auditText(action, null, lang);
    expect(text).not.toBe(action); expect(text.length).toBeGreaterThan(0);
    if (lang === "zh-TW") { expect(text).toMatch(/\p{Script=Han}/u); expect(text).not.toMatch(kana); }
    if (lang === "en") expect(text).toMatch(english);
    if (lang === "ja") expect(text).toMatch(kana);
    expect(auditText(action, { id: 7, secret: "never-show", before: { secret: "never-show" } }, lang)).not.toContain("never-show");
  }
  expect(auditText("settings.update", { after: { general: { language: "zh-TW" } } }, "zh-TW")).toBe("設定已更新: 繁體中文");
  for (const [lang, label] of [["zh-TW", "設定已更新"], ["en", "Settings updated"], ["ja", "設定を更新"]] as const) for (const language of languages) {
    expect(auditText("settings.update", { after: { general: { language } } }, lang)).toBe(`${label}: ${choose(["繁體中文", "English", "日本語"], language)}`);
    expect(auditText("proxy_hosts.create", { after: { general: { language } } }, lang)).not.toContain(languageNames[language]);
  }
  expect(auditText("settings.update", { after: { general: { language: "fr" } } }, "ja")).toBe("設定を更新");
  expect(["proxy_hosts.create", "dead_hosts.enable", "access_lists.delete", "streams.disable"].map((action) => auditText(action, null, "ja"))).toEqual(["プロキシホストを作成", "404 ホストを有効化", "アクセスリストを削除", "ストリームを無効化"]);
  expect(auditText("updates.advisory.update", { id: "CVE-2026-1234", status: "not_affected" }, "ja")).toBe("セキュリティ情報を更新: CVE-2026-1234, 影響なし");
  expect(auditText("updates.advisory.update", { id: "CVE-2026-1234", status: "not_affected" }, "zh-TW")).toBe("安全公告已更新: CVE-2026-1234, 不受影響");
  expect(languages.map((lang) => auditText("import.create", null, lang))).toEqual(["已匯入資料", "Data imported", "データをインポート"]);
  expect(auditText("future.action", { secret: "never-show" }, "zh-TW")).toBe("future.action");
});

test("an auto-apply audit names its change count instead of printing a bare number", () => {
  const diff = { item: "geoip", outcome: "unchanged", changed: 0 };
  expect(auditText("updates.auto_apply.geoip", diff, "zh-TW")).toBe("GeoIP 自動更新: 變更 0 項, 無變更");
  expect(auditText("updates.auto_apply.geoip", diff, "en")).toBe("Automatic GeoIP update: 0 changed, unchanged");
  expect(auditText("updates.auto_apply.geoip", diff, "ja")).toBe("GeoIP の自動更新: 変更 0 件, 変更なし");
});
