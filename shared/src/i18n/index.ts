import type { EventType } from "../notifications";
import type { Severity, AdvisoryStatus } from "../intel";
import type { OutboxStatus } from "../notifications";
import { HealthErrorSchema, HealthKindSchema } from "../health";
import type { HealthError } from "../health";
import type { SecurityAuditAction } from "../security";
import { LanguageSchema, choose, say } from "./language";
import type { Texts } from "./language";
import { languageNames } from "./languages";
import type { Language } from "./languages";
export { LanguageSchema } from "./language";
export * from "./languages";
export * from "./mcp";
/* eslint-disable security/detect-object-injection -- Catalog keys are closed TypeScript unions; arbitrary audit actions use Map.get. */

export interface MessageText { title: string; body: string }

export const eventLabels = {
  advisory: ["安全公告", "Security advisory", "セキュリティ情報"], release_available: ["新版本", "Release available", "新しいバージョン"],
  hub_rules_updated: ["CrowdSec 規則庫已更新", "Hub rules updated", "CrowdSec Hub のルール更新"],
  certificate_renewal_failed: ["憑證續期失敗", "Certificate renewal failed", "証明書の更新に失敗"], certificate_expiring: ["憑證即將到期", "Certificate expiring", "証明書の期限切れ間近"],
  config_apply_failed: ["設定套用失敗", "Configuration apply failed", "設定の適用に失敗"], config_rolled_back: ["設定已回復", "Configuration rolled back", "設定をロールバック"],
  config_drift: ["設定被變更", "Configuration drift", "設定の変更を検出"], supervisor_restart: ["服務已重新啟動", "Service restarted", "サービスの再起動"],
  waf_digest: ["WAF 摘要", "WAF summary", "WAF ダイジェスト"], login_failed_burst: ["短時間內多次登入失敗", "Failed login burst", "サインイン失敗の多発"],
  login_new_admin_ip: ["管理員從新位址登入", "New administrator address", "新しいアドレスからの管理者サインイン"], second_factor_disabled: ["兩步驟驗證已停用", "Second factor disabled", "2 段階認証の無効化"],
  integrity_check_failed: ["資料庫完整性檢查失敗", "Database integrity check failed", "データベースの整合性チェックに失敗"], source_failed: ["來源檢查失敗", "Source failed", "ソースの確認に失敗"],
  source_recovered: ["來源已恢復", "Source recovered", "ソースの復旧"], data_update_applied: ["資料更新已套用", "Data update applied", "データ更新を適用"],
  data_update_rolled_back: ["資料更新已回復", "Data update rolled back", "データ更新をロールバック"], host_down: ["服務異常", "Service down", "サービスの異常"], host_recovered: ["服務已恢復", "Service recovered", "サービスの復旧"], test: ["通知測試", "Notification test", "通知テスト"],
} as const satisfies Record<EventType, Texts>;
const severities = { critical: ["嚴重", "critical", "緊急"], high: ["高", "high", "高"], medium: ["中", "medium", "中"], low: ["低", "low", "低"] } as const satisfies Record<Severity, Texts>;
const advisoryStatuses = { open: ["待處理", "Open", "未対応"], fixed_in_image: ["映像已修補", "Fixed in image", "イメージで修正済み"], ignored: ["已忽略", "Ignored", "無視"], not_affected: ["不受影響", "Not affected", "影響なし"] } as const satisfies Record<AdvisoryStatus, Texts>;
const outboxStatuses = { queued: ["等待送達", "Queued", "配信待ち"], sent: ["已送達", "Sent", "配信済み"], failed: ["送達失敗", "Failed", "失敗"] } as const satisfies Record<OutboxStatus, Texts>;
export const eventTypeLabel = (type: EventType, lang: Language): string => choose(eventLabels[type], lang);
export const severityLabel = (severity: Severity, lang: Language): string => choose(severities[severity], lang);
export const advisoryStatusLabel = (status: AdvisoryStatus, lang: Language): string => choose(advisoryStatuses[status], lang);
export const outboxStatusLabel = (status: OutboxStatus, lang: Language): string => choose(outboxStatuses[status], lang);
export const notificationText = {
  subjectPrefix: (lang: Language): string => say(lang, "[npc]", "[npc]", "[npc]"),
  dailyDigest: (lang: Language): string => say(lang, "每日通知摘要", "Daily notification digest", "通知の日次ダイジェスト"),
  openInstance: (lang: Language): string => say(lang, "在 npc 開啟", "Open in npc", "npc で開く"),
  count: (type: EventType, count: number, lang: Language): string => `${eventTypeLabel(type, lang)}: ${count}`,
  more: (count: number, lang: Language): string => say(lang, `另有 ${count} 筆事件，請查看事件紀錄。`, `${count} more events in the event log.`, `ほかに ${count} 件のイベントがあります。イベントログを確認してください。`),
  wafDigestTruncated: (total: number | undefined, lang: Language): string => say(lang,
    `告警數量過多，各主機阻擋次數只依最新的部分告警統計。期間告警總數：${total ?? "未知"}。`,
    `Too many alerts: blocks per host are counted from the newest alerts only. Total alerts in the period: ${total ?? "unknown"}.`,
    `アラートが多すぎるため、ホスト別のブロック数は新しいアラートだけで集計しています。期間中のアラート総数：${total ?? "不明"}`),
};

const healthErrors = {
  refused: ["連線被拒絕，服務可能沒有執行", "connection refused; the service may not be running", "接続が拒否されました（サービスが起動していない可能性があります）"], timeout: ["10 秒內沒有回應", "no answer within 10 seconds", "10 秒以内に応答がありませんでした"],
  name_not_found: ["找不到主機名稱，容器可能已停止", "host name not found; the container may be stopped", "ホスト名が見つかりません（コンテナが停止している可能性があります）"], unreachable: ["網路無法到達", "network unreachable", "ネットワークに到達できません"],
  closed: ["連線後立即被關閉", "connection closed at once", "接続直後に切断されました"], tls: ["TLS 交握失敗", "TLS handshake failed", "TLS ハンドシェイクに失敗しました"],
  http_status: ["回應伺服器錯誤", "answered with a server error", "サーバーエラーが返されました"], other: ["無法連線", "could not connect", "接続できませんでした"],
} as const satisfies Record<HealthError, Texts>;
export const healthErrorText = (error: HealthError, httpStatus: number | null, lang: Language): string =>
  error === "http_status" && httpStatus !== null ? say(lang, `回應 HTTP ${httpStatus}`, `answered HTTP ${httpStatus}`, `HTTP ${httpStatus} が返されました`) : choose(healthErrors[error], lang);
export function durationText(seconds: number, lang: Language): string {
  const minutes = Math.floor(seconds / 60), hours = Math.floor(minutes / 60), days = Math.floor(hours / 24);
  if (minutes < 1) return say(lang, "不到 1 分鐘", "less than 1 minute", "1 分未満");
  if (hours < 1) return say(lang, `${minutes} 分鐘`, `${minutes} min`, `${minutes} 分`);
  if (days < 1) return say(lang, `${hours} 小時 ${minutes % 60} 分鐘`, `${hours} h ${minutes % 60} min`, `${hours} 時間 ${minutes % 60} 分`);
  return say(lang, `${days} 天 ${hours % 24} 小時`, `${days} d ${hours % 24} h`, `${days} 日 ${hours % 24} 時間`);
}

type Data = Readonly<Record<string, unknown>>;
const string = (data: Data, key: string): string | undefined => typeof data[key] === "string" ? data[key] : undefined;
const number = (data: Data, key: string): number | undefined => typeof data[key] === "number" && Number.isFinite(data[key]) ? data[key] : undefined;
const strings = (data: Data, key: string): string[] | undefined => Array.isArray(data[key]) && data[key].every((v: unknown) => typeof v === "string") ? data[key] : undefined;
const object = (value: unknown): Data => value !== null && typeof value === "object" && !Array.isArray(value) ? value as Data : {};
const dataItem = (item: string, lang: Language): string => item === "hub" ? say(lang, "CrowdSec 規則庫", "CrowdSec hub", "CrowdSec Hub") : item === "ips" ? say(lang, "IPS 規則", "IPS rules", "IPS ルール") : item === "geoip" ? "GeoIP" : item === "cloudflare" ? say(lang, "Cloudflare 受信任代理", "Cloudflare trusted proxies", "信頼するプロキシ（Cloudflare）") : item;
const possessive = (name: string): string => /[!-~]$/u.test(name) ? `${name} の` : `${name}の`;
const rows = (data: Data, key: string, name: string, count: string): string | undefined => {
  const value = data[key];
  if (!Array.isArray(value)) return undefined;
  const parsed = value.map((row: unknown) => object(row));
  if (parsed.some((row) => string(row, name) === undefined || number(row, count) === undefined)) return undefined;
  return parsed.map((row) => `${string(row, name)}: ${number(row, count)}`).join(", ");
};

export function eventText(type: EventType, data: Data, lang: Language, fallback?: MessageText): MessageText {
  const missing = () => fallback ?? { title: eventTypeLabel(type, "en"), body: "" };
  const title = eventTypeLabel(type, lang);
  switch (type) {
    case "advisory": {
      const id = string(data, "id"), component = string(data, "component"), summary = string(data, "summary");
      if (id === undefined || component === undefined || summary === undefined) return missing();
      return { title: say(lang, `${component} 安全公告：${id}`, `${id}: ${component}`, `${component} のセキュリティ情報：${id}`), body: summary };
    }
    case "release_available": {
      const component = string(data, "component"), version = string(data, "version"), current = string(data, "currentVersion");
      if (component === undefined || version === undefined || current === undefined) return missing();
      return { title: say(lang, `${component} 新版本 ${version} 已推出`, `${component} ${version} available`, `${component} の新しいバージョン ${version} が公開されました`),
        body: say(lang, `此映像目前使用 ${current}。`, `This image ships ${current}.`, `このイメージに含まれるバージョンは ${current} です。`) };
    }
    case "hub_rules_updated": {
      const count = number(data, "count"), changed = strings(data, "changed"), patches = strings(data, "cveRules");
      if (count === undefined || changed === undefined || patches === undefined) return missing();
      const patchCount = number(data, "cveRuleCount") ?? patches.length;
      return { title, body: say(lang, `已更新 ${count} 項規則；CVE 修補規則：${patchCount} 項。`, `${count} rules updated; ${patchCount} CVE patch rules.`, `${count} 件のルールを更新しました。CVE パッチルールは ${patchCount} 件です。`) + (changed.length ? `\n${changed.join(", ")}` : "") };
    }
    case "certificate_renewal_failed": case "certificate_expiring": {
      const name = string(data, "name"), domains = strings(data, "domainNames");
      if (name === undefined || domains === undefined) return missing();
      const error = string(data, "error"), days = number(data, "daysLeft");
      if (type === "certificate_renewal_failed" && error === undefined || type === "certificate_expiring" && days === undefined) return missing();
      return { title: `${title}: ${name}`, body: [domains.join(", "), type === "certificate_expiring" ? say(lang, `憑證將於 ${Math.ceil(days!)} 天後到期。`, `Certificate expires in ${Math.ceil(days!)} days.`, `証明書の有効期限はあと ${Math.ceil(days!)} 日です。`) : error!].filter(Boolean).join("\n") };
    }
    case "config_apply_failed": case "config_rolled_back": {
      const error = string(data, "error"), trigger = string(data, "trigger"), generation = number(data, "generation");
      if (error === undefined || trigger === undefined || !(data["generation"] === null || number(data, "generation") !== undefined)) return missing();
      return { title: `nginx ${title}`, body: say(lang, `設定版本：${generation ?? "未知"}；觸發原因：${trigger}`, `Generation: ${generation ?? "unknown"}; trigger: ${trigger}`, `設定バージョン：${generation ?? "不明"}、トリガー：${trigger}`) + `\n${error}` };
    }
    case "config_drift": {
      const files = strings(data, "files"), total = number(data, "total");
      if (files === undefined || total === undefined) return missing();
      return { title: say(lang, "偵測到 nginx 設定被變更", "nginx configuration drift detected", "nginx 設定の変更を検出"), body: say(lang, `${total} 個設定檔案與已套用版本不同。`, `${total} configuration files differ from the applied generation.`, `${total} 件の設定ファイルが、適用済みの設定バージョンと異なります。`) + `\n${files.join(", ")}` };
    }
    case "supervisor_restart": {
      const process = string(data, "process"), restarts = number(data, "restarts"), exitCode = number(data, "exitCode");
      if (process === undefined || restarts === undefined || typeof data["crashLoop"] !== "boolean" || !(data["exitCode"] === null || number(data, "exitCode") !== undefined)) return missing();
      return { title: say(lang, `${process} 已重新啟動${data["crashLoop"] ? "（反覆異常終止）" : ""}`, `${process} restarted${data["crashLoop"] ? " (crash loop)" : ""}`, `${process} が再起動しました${data["crashLoop"] ? "（異常終了の繰り返し）" : ""}`),
        body: say(lang, `${process} 結束代碼為 ${exitCode ?? "未知"}；累計重新啟動 ${restarts} 次。`, `${process} restarted after exit ${exitCode ?? "unknown"}; ${restarts} total restarts.`, `${process} が終了したため、再起動しました（終了コード：${exitCode ?? "不明"}）。再起動は累計 ${restarts} 回です。`) };
    }
    case "waf_digest": {
      const blocks = rows(data, "blocksPerHost", "host", "blocks"), sources = rows(data, "topBannedSources", "source", "decisions"), count = number(data, "newDecisions");
      if (blocks === undefined || sources === undefined || count === undefined) return missing();
      return { title: say(lang, "每日 WAF／IPS 摘要", "Daily WAF / IPS summary", "WAF / IPS の日次ダイジェスト"),
        body: say(lang, `封鎖黑名單新增 ${count} 筆。\n各主機阻擋次數：${blocks || "無"}。\n主要封鎖來源：${sources || "無"}。`, `${count} new on the blocklist.\nBlocks per host: ${blocks || "none"}.\nTop banned sources: ${sources || "none"}.`,
          `ブロックリストへの追加：${count} 件\nホスト別のブロック数：${blocks || "なし"}\nブロックの多い送信元：${sources || "なし"}`) +
          (data["truncated"] === true ? `\n${notificationText.wafDigestTruncated(number(data, "totalAlerts"), lang)}` : "") };
    }
    case "login_failed_burst": case "login_new_admin_ip": {
      const email = string(data, "email"), address = string(data, "address");
      if (email === undefined || address === undefined) return missing();
      return { title, body: type === "login_failed_burst" ? say(lang, `${email} 從 ${address} 短時間內多次登入失敗，已觸發登入鎖定。`, `Failed login burst for ${email} from ${address}.`,
        `${address} から ${email} へのサインインが短時間に何度も失敗したため、サインインをロックしました。`) :
        say(lang, `${email} 從 ${address} 登入；此使用者在過去 30 天未曾使用此位址。`, `${email} signed in from ${address}, unseen for this user in 30 days.`, `${email} が ${address} からサインインしました。このユーザーが過去 30 日間に使用していないアドレスです。`) };
    }
    case "second_factor_disabled": {
      const email = string(data, "email"); if (email === undefined) return missing();
      return { title, body: say(lang, `${email} 已停用 TOTP。`, `${email} disabled TOTP.`, `${email} が 2 段階認証を無効にしました。`) };
    }
    case "integrity_check_failed": {
      const result = string(data, "result"); return result === undefined ? missing() : { title, body: result };
    }
    case "source_failed": case "source_recovered": {
      const source = string(data, "source"), error = string(data, "error");
      if (source === undefined || type === "source_failed" && error === undefined) return missing();
      return { title: say(lang, `${source} ${type === "source_failed" ? "連續三次檢查失敗" : "已恢復"}`, `${source} ${type === "source_failed" ? "failed three checks" : "recovered"}`,
        `${source} ${type === "source_failed" ? "の確認に 3 回連続で失敗しました" : "が復旧しました"}`), body: error ?? "" };
    }
    case "data_update_applied": case "data_update_rolled_back": {
      const item = string(data, "item"), outcome = string(data, "outcome");
      if (item === undefined || outcome === undefined) return missing();
      const edition = string(data, "edition"), name = dataItem(item, lang);
      if (item === "ips" && type === "data_update_applied") return {
        title: say(lang, "IPS 規則已更新", "IPS rules updated", "IPS ルールを更新しました"),
        body: say(lang, `已準備 ${number(data, "count") ?? 0} 條規則。${data["running"] === false ? "IPS 尚未執行。" : ""}`,
          `${number(data, "count") ?? 0} rules prepared.${data["running"] === false ? " IPS not running." : ""}`,
          `${number(data, "count") ?? 0} 件のルールを準備しました。${data["running"] === false ? "IPS は稼働していません。" : ""}`),
      };
      return { title: say(lang, `${name} 自動更新${type === "data_update_applied" ? "已套用" : "失敗"}`, `Automatic ${item} update ${type === "data_update_applied" ? "applied" : "failed"}`,
        `${possessive(name)}自動更新${type === "data_update_applied" ? "を適用しました" : "に失敗しました"}`),
        body: type === "data_update_applied" ? say(lang, `${name} 資料已更新${edition ? `至 ${edition} 版本` : ""}。`, `${item} data updated${edition ? ` to edition ${edition}` : ""}.`, `${possessive(name)}データを${edition ? ` ${edition} 版に` : ""}更新しました。`) :
          outcome === "rolled_back" ? say(lang, "自動更新失敗，已回復先前資料。", "Automatic update failed; previous data restored.", "自動更新に失敗したため、以前のデータに戻しました。") : say(lang, "自動更新失敗，請在重試前檢查目前使用的資料。", "Automatic update failed; check the active data before retrying.",
            "自動更新に失敗しました。再試行する前に、使用中のデータを確認してください。") };
    }
    case "host_down": case "host_recovered": {
      const kind = HealthKindSchema.safeParse(data["kind"]), name = string(data, "name"), target = string(data, "target");
      if (!kind.success || name === undefined || target === undefined) return missing();
      const subject = kind.data === "stream" ? say(lang, `串流連接埠 ${name}`, `Stream port ${name}`, `ストリームのポート ${name}`) : name;
      if (type === "host_recovered") {
        const seconds = number(data, "downSeconds"); if (seconds === undefined) return missing();
        return { title: say(lang, `${subject} 已恢復`, `${subject} is back`, `${subject} が復旧しました`), body: say(lang, `中斷時間：${durationText(seconds, lang)}。\n檢查對象：${target}`, `Down for ${durationText(seconds, lang)}.\nChecked: ${target}`, `停止時間は ${durationText(seconds, lang)}でした。\n確認先：${target}`) };
      }
      const error = HealthErrorSchema.safeParse(data["error"]), failures = number(data, "failures"); if (!error.success || failures === undefined) return missing();
      const reason = healthErrorText(error.data, number(data, "httpStatus") ?? null, lang);
      return { title: say(lang, `${subject} 沒有正常回應`, `${subject} is not responding`, `${subject} が正常に応答していません`), body: say(lang, `連續 ${failures} 次檢查失敗：${reason}。\n檢查對象：${target}`, `${failures} checks in a row failed: ${reason}.\nChecked: ${target}`,
        `ヘルスチェックに ${failures} 回連続で失敗しました：${reason}。\n確認先：${target}`) };
    }
    case "test": return { title: say(lang, "通知管道測試", "Notification channel test", "通知チャネルのテスト"), body: say(lang, "Menshen 可以透過此通知管道送達訊息。", "Menshen can deliver to this channel.", "Menshen からこの通知チャネルにメッセージを配信できます。") };
  }
}

const securityAudits = {
  "security.settings.update": ["安全設定已更新", "Security settings updated", "セキュリティ設定を更新"],
  "security.decisions.create": ["已加入封鎖黑名單", "Added to the blocklist", "ブロックリストに追加"], "security.decisions.delete": ["已從封鎖黑名單移除", "Removed from the blocklist", "ブロックリストから削除"], "security.decisions.unban": ["位址封鎖已解除", "Address unbanned", "アドレスのブロックを解除"],
  "security.allowlists.entries.create": ["白名單項目已新增", "Allowlist entry created", "許可リストの項目を追加"], "security.allowlists.entries.delete": ["白名單項目已刪除", "Allowlist entry deleted", "許可リストの項目を削除"],
  "security.hub.update": ["CrowdSec 規則庫索引已更新", "CrowdSec hub index updated", "CrowdSec Hub のインデックスを更新"], "security.hub.upgrade": ["CrowdSec 規則庫已升級", "CrowdSec hub upgraded", "CrowdSec Hub をアップグレード"],
  "security.geoip.update": ["GeoIP 已更新", "GeoIP updated", "GeoIP を更新"], "security.trusted-proxies.refresh": ["受信任代理已更新", "Trusted proxies refreshed", "信頼するプロキシを更新"],
  "security.waf-exclusions.create": ["WAF 排除規則已新增", "WAF exclusion created", "WAF 除外ルールを追加"], "security.waf-exclusions.delete": ["WAF 排除規則已刪除", "WAF exclusion deleted", "WAF 除外ルールを削除"],
  "security.passkeys.register": ["通行金鑰已註冊", "Passkey registered", "パスキーを登録"], "security.passkeys.login": ["使用通行金鑰登入", "Signed in with a passkey", "パスキーでサインイン"],
  "security.passkeys.rename": ["通行金鑰已重新命名", "Passkey renamed", "パスキーの名前を変更"], "security.passkeys.delete": ["通行金鑰已刪除", "Passkey deleted", "パスキーを削除"],
  "updates.advisory.update": ["安全公告已更新", "Advisory updated", "セキュリティ情報を更新"], "updates.check": ["已檢查更新", "Updates checked", "アップデートを確認"],
  "notifications.channels.create": ["通知管道已建立", "Notification channel created", "通知チャネルを作成"], "notifications.channels.update": ["通知管道已更新", "Notification channel updated", "通知チャネルを更新"],
  "notifications.channels.delete": ["通知管道已刪除", "Notification channel deleted", "通知チャネルを削除"], "notifications.channels.test": ["已測試通知管道", "Notification channel tested", "通知チャネルをテスト"],
  "notifications.outbox.retry": ["已重試通知送達", "Notification delivery retried", "通知の配信を再試行"],
  "updates.auto_apply.hub": ["CrowdSec 規則庫自動更新", "Automatic CrowdSec hub update", "CrowdSec Hub の自動更新"], "updates.auto_apply.geoip": ["GeoIP 自動更新", "Automatic GeoIP update", "GeoIP の自動更新"],
  "updates.auto_apply.cloudflare": ["Cloudflare 受信任代理自動更新", "Automatic Cloudflare trusted proxy update", "信頼するプロキシ（Cloudflare）の自動更新"],
  "updates.auto_apply.ips": ["IPS 規則自動更新", "Automatic IPS rules update", "IPS ルールの自動更新"],
  "security.ips.rules.update": ["IPS 規則已更新", "IPS rules updated", "IPS ルールを更新"], "security.ips.update": ["IPS 開關已變更", "IPS switch changed", "IPS の切り替え"],
  "backup.create": ["備份已建立", "Backup created", "バックアップを作成"], "backup.restore": ["已排定還原備份", "Backup restore staged", "バックアップの復元を予約"],
} as const satisfies Record<SecurityAuditAction, Texts>;
const auditLabels = new Map<string, Texts>(Object.entries(securityAudits));
for (const [action, zh, en, ja] of [
  ["setup.complete", "初始管理員已建立", "Initial admin created", "最初の管理者を作成"], ["auth.login", "已登入", "Signed in", "サインイン"], ["auth.login.failed", "登入失敗", "Sign-in failed", "サインインに失敗"],
  ["auth.logout", "已登出", "Signed out", "サインアウト"], ["auth.password.change", "密碼已變更", "Password changed", "パスワードを変更"], ["auth.totp.enroll", "已開始註冊 TOTP", "TOTP enrollment started", "2 段階認証の登録を開始"],
  ["auth.totp.confirm", "TOTP 已啟用", "TOTP enabled", "2 段階認証を有効化"], ["auth.totp.disable", "TOTP 已停用", "TOTP disabled", "2 段階認証を無効化"],
  ["api_token.create", "API 權杖已建立", "API token created", "API トークンを作成"], ["api_token.revoke", "API 權杖已撤銷", "API token revoked", "API トークンの失効"],
  ["user.create", "使用者已建立", "User created", "ユーザーを作成"], ["user.update", "使用者已更新", "User updated", "ユーザーを更新"], ["user.delete", "使用者已刪除", "User deleted", "ユーザーを削除"],
  ["logs.settings.update", "連線紀錄設定已更新", "Access log settings updated", "アクセスログの設定を更新"],
  ["settings.update", "設定已更新", "Settings updated", "設定を更新"], ["nginx.apply", "已套用 nginx 設定", "nginx configuration applied", "nginx 設定を適用"], ["import.create", "已匯入資料", "Data imported", "データをインポート"],
  ["mcp.call", "AI 助理查詢", "AI assistant query", "AI アシスタントによる照会"],
  ["mcp.proposal.create", "AI 助理提出修改", "AI assistant proposed changes", "AI アシスタントが変更を提案"], ["mcp.proposal.approve", "已核准 AI 提案", "AI proposal approved", "AI の提案を承認"],
  ["mcp.proposal.reject", "已拒絕 AI 提案", "AI proposal rejected", "AI の提案を却下"], ["mcp.proposal.cancel", "AI 提案已撤回", "AI proposal withdrawn", "AI の提案を取り下げ"],
  ["mcp.proposal.finish", "AI 提案已執行", "AI proposal carried out", "AI の提案を実行"],
  ["certificate.create", "憑證已建立", "Certificate created", "証明書を作成"], ["certificate.update", "憑證已更新", "Certificate updated", "証明書の設定を変更"], ["certificate.delete", "憑證已刪除", "Certificate deleted", "証明書を削除"],
  ["certificate.renew", "已要求憑證續期", "Certificate renewal requested", "証明書の更新を要求"],
  ["certificates.post", "憑證已建立", "Certificate created", "証明書を作成"], ["certificates.patch", "憑證已更新", "Certificate updated", "証明書の設定を変更"],
  ["certificates.delete", "憑證已刪除", "Certificate deleted", "証明書を削除"], ["certificates.renew", "已要求憑證續期", "Certificate renewal requested", "証明書の更新を要求"],
  ["dns-credentials.post", "DNS 認證資料已建立", "DNS credential created", "DNS 認証情報を作成"], ["dns-credentials.patch", "DNS 認證資料已更新", "DNS credential updated", "DNS 認証情報を更新"],
  ["dns-credentials.delete", "DNS 認證資料已刪除", "DNS credential deleted", "DNS 認証情報を削除"], ["dns-credentials.test", "已測試 DNS 認證資料", "DNS credential tested", "DNS 認証情報をテスト"],
]) auditLabels.set(action!, [zh!, en!, ja!]);
for (const [table, zh, en, ja] of [
  ["proxy_hosts", "代理主機", "Proxy host", "プロキシホスト"], ["redirection_hosts", "轉址主機", "Redirection host", "リダイレクトホスト"], ["dead_hosts", "404 主機", "404 host", "404 ホスト"],
  ["streams", "串流轉發", "Stream", "ストリーム"], ["access_lists", "存取清單", "Access list", "アクセスリスト"],
]) for (const [verb, zhVerb, enVerb, jaVerb] of [["create", "已建立", "created", "作成"], ["update", "已更新", "updated", "更新"], ["delete", "已刪除", "deleted", "削除"], ["enable", "已啟用", "enabled", "有効化"], ["disable", "已停用", "disabled", "無効化"]]) {
  auditLabels.set(`${table}.${verb}`, [`${zh}${zhVerb}`, `${en} ${enVerb}`, `${ja}を${jaVerb}`]);
}
export const auditActions: readonly string[] = [...auditLabels.keys()];
const auditObjects = new Map<string, Texts>([
  ["user", ["使用者", "User", "ユーザー"]], ["users", ["使用者", "User", "ユーザー"]],
  ["api_token", ["API 權杖", "API token", "API トークン"]], ["passkey", ["通行金鑰", "Passkey", "パスキー"]],
  ["settings", ["設定", "Settings", "設定"]], ["generation", ["設定版本", "Configuration generation", "設定バージョン"]],
  ["proxy_hosts", ["代理主機", "Proxy host", "プロキシホスト"]], ["redirection_hosts", ["轉址主機", "Redirection host", "リダイレクトホスト"]],
  ["dead_hosts", ["404 主機", "404 host", "404 ホスト"]], ["streams", ["串流轉發", "Stream", "ストリーム"]],
  ["access_lists", ["存取清單", "Access list", "アクセスリスト"]], ["access_list_auth", ["基本驗證項目", "Basic-auth entry", "Basic 認証の項目"]],
  ["access_list_clients", ["用戶端規則", "Client rule", "クライアントルール"]], ["proxy_host_locations", ["自訂路徑", "Custom location", "カスタムロケーション"]],
  ["certificate", ["憑證", "Certificate", "証明書"]], ["certificates", ["憑證", "Certificate", "証明書"]],
  ["dns-credentials", ["DNS 認證資料", "DNS credential", "DNS 認証情報"]], ["security", ["安全", "Security", "セキュリティ"]],
  ["waf_exclusion", ["WAF 排除規則", "WAF exclusion", "WAF 除外ルール"]], ["updates", ["更新", "Updates", "アップデート"]],
  ["notification", ["通知", "Notification", "通知"]], ["backup", ["備份", "Backup", "バックアップ"]],
  ["mcp", ["AI 助理", "AI assistant", "AI アシスタント"]],
]);
export const auditObjectTypes: readonly string[] = [...auditObjects.keys()];
export function auditObjectLabel(objectType: string, lang: Language): string {
  const label = auditObjects.get(objectType);
  return label ? choose(label, lang) : objectType;
}
export function auditText(action: string, diff: unknown, lang: Language): string {
  const label = auditLabels.get(action);
  if (!label) return action;
  const data = object(diff), after = object(data["after"]);
  const details: string[] = [];
  for (const key of ["id", "name", "tool", "email", "source", "value", "edition", "changed"] as const) {
    const value = data[key];
    if (key === "changed" && typeof value === "number") details.push(say(lang, `變更 ${value} 項`, `${value} changed`, `変更 ${value} 件`));
    else if (typeof value === "string" || typeof value === "number") details.push(String(value));
  }
  const status = string(data, "status");
  if (status && Object.hasOwn(advisoryStatuses, status)) details.push(advisoryStatusLabel(status as AdvisoryStatus, lang));
  const outcome = string(data, "outcome");
  const outcomes = new Map<string, Texts>([["applied", ["已套用", "applied", "適用済み"]], ["unchanged", ["無變更", "unchanged", "変更なし"]], ["rolled_back", ["已回復", "rolled back", "ロールバック済み"]], ["failed", ["失敗", "failed", "失敗"]], ["cancelled", ["已取消", "cancelled", "キャンセル済み"]], ["succeeded", ["成功", "succeeded", "成功"]], ["invalid", ["參數無效", "invalid arguments", "引数が無効"]], ["outdated", ["設定已變動，未套用", "outdated, not applied", "設定が変わったため未適用"]]]);
  if (outcome && outcomes.has(outcome)) details.push(choose(outcomes.get(outcome)!, lang));
  if (action === "security.ips.update") details.push(data["enabled"] === true ? say(lang, "開啟", "on", "オン") : say(lang, "關閉", "off", "オフ"));
  const language = LanguageSchema.safeParse(object(after["general"])["language"]);
  if (action === "settings.update" && language.success) details.push(languageNames[language.data]);
  return choose(label, lang) + (details.length ? `: ${details.join(", ")}` : "");
}
