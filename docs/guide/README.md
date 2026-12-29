繁體中文 | [English](en/README.md)

# Menshen 使用指南

本指南適用於 [v0.4.1](../releases/v0.4.1.md)，頁面名稱與介面一致。各版本的變更見[發行說明](../releases/)。

1. [安裝與首次設定](01-installation.md)：Compose、連接埠、資料目錄、管理員與登入保護。
2. [代理主機與其他主機](02-hosts.md)：代理、轉址、404、串流轉發、存取清單與上游 DNS。
3. [憑證](03-certificates.md)：HTTP-01、Cloudflare DNS-01、自訂憑證、用戶端 CA 與續期。
4. [安全與 WAF](04-security.md)：CrowdSec、封鎖黑名單、允許白名單、告警、排除、GeoIP 與管理主機。
5. [更新情報與通知](05-updates-notifications.md)：元件清單、來源、安全公告、通知管道與自動資料更新。
6. [監控](06-metrics.md)：流量、已攔截請求、每台主機摘要與近似 p95。
7. [備份與還原](07-backup-restore.md)：加密備份、全新執行個體還原與失敗處理。
8. [升級與維運](08-operations.md)：更換映像、資料庫遷移、紀錄、健康狀態與 DNS。
9. [疑難排解](09-troubleshooting.md)：管理介面、502、憑證、來源、通知、還原與重新啟動問題。
10. [AI 助理（MCP）](10-ai-assistant.md)：以自己的 AI 工具查詢設定、找出被擋的原因並提出修改（v0.2.8 起）。

管理員（`admin`）可變更所有設定。操作員（`operator`）可管理自己擁有的主機、憑證、DNS 認證資料與存取清單；檢視者（`viewer`）只能讀取。備份、全域設定與進階 nginx 設定須由管理員操作。

本文的 Compose 指令都在安裝目錄（例如 `/opt/npc`）執行。

[回到專案 README](../../README.zh-TW.md)
