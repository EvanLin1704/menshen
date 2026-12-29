繁體中文 | [English](en/08-operations.md)

# 08 升級與維運

[目錄](README.md) · [上一章](07-backup-restore.md) · [下一章：疑難排解](09-troubleshooting.md)

## 升級映像

1. 閱讀目標版本的發行說明，記下目前的映像標籤，並先完成[備份](07-backup-restore.md)。
2. 從 GitHub Release 下載新版本的 `compose.yaml`；映像會在啟動時自動下載。離線主機另外下載映像 tar，以 `docker load -i menshen-<tag>-linux-amd64.tar` 載入。
3. 在安裝目錄以新版 `compose.yaml` 取代舊檔，並合併自己調整的連接埠、掛載與 `.env`；保留原本的 `data/`。已使用新版 Compose 時，也可以只更新 `image:` 的版本。從 v0.3.1 以前的版本升級時，請改用新版 Compose（映像名稱已改變；v0.2.1 以前另有容器內連接埠的變更）。啟動新版本：

```sh
docker compose up -d
docker compose logs --tail=100 npc
curl -fsS http://localhost:81/healthz
```

4. 查看紀錄、健康資訊與網站回應，確認版本、nginx、CrowdSec 與設定套用結果。確認不再需要舊映像時，可用 `docker image rm ghcr.io/evanlin1704/menshen:<old-tag>` 移除（v0.2.8 到 v0.3.1 的映像名稱是 `menshen`，更早是 `nginx-proxy-control`）。

詳細指令與 `sed` 範例見[安裝與升級說明](../../release/README.md)。

資料庫遷移在啟動時自動執行。升級會改變資料格式，不能保證直接換回舊映像就能讀取新資料；若要退版，須使用相容映像與升級前的完整資料備份。備份還原同樣會檢查遷移相容性。

## 紀錄與健康狀態

`docker compose logs npc` 可查看 Menshen、nginx 與 CrowdSec 的容器輸出；伺服器紀錄與 API 原始錯誤維持英文。nginx 另有 CrowdSec 使用的 `/data/logs/nginx-access.log`，超過 64 MiB 時輪替，保留前一份 `.1`。由 CrowdSec 或 WAF 直接擋下的請求在這份紀錄的狀態碼寫為 444，避免被重複計入封鎖條件；訪客實際收到的狀態碼請看**連線紀錄**。JSON 存取紀錄可啟用 IP 匿名化，但 CrowdSec 的獨立紀錄仍需保留真實位址。

在管理介面的同一個來源開啟 `/healthz`，例如 `http://<server>:81/healthz`。回應包含版本、程序執行時間、nginx 及 CrowdSec 狀態。**HTTP 200 與 `status: "ok"` 只表示控制平面回應，仍須檢查 `nginx.running`、CrowdSec 的 `running`／`lapi` 與實際網站。**

**儀表板**顯示控制平面、nginx 與安全狀態；**稽核紀錄**可依操作人、動作、物件與時間篩選。若顯示**偵測到設定被變更**，代表產生的設定與預期不同，先確認變更來源，再由管理員重新套用，不要直接修改 `data/nginx/current` 下的產生檔案。

## 自動更新的啟動等待

常說的「5 分鐘啟動等待」實際為每次排程器啟動後隨機等待 **2–5 分鐘**，只限制自動資料套用；手動操作與更新情報來源檢查有各自流程。等待結束後，作業仍須符合啟用開關與排程，並非所有資料都立刻更新。請勿因啟動第一分鐘沒有自動更新就判定故障。

規則庫每日於設定小時加上隨機偏移執行，GeoIP 檢查每月資料版本，Cloudflare 約每週執行。變更**更新 → 原則**的設定會通知排程器，另有十分鐘一次的設定檢查。結果可在**稽核紀錄**與**通知**查看；Menshen 不會透過 Docker socket 自行拉取或更換映像。

## DNS 與資料位置

若更新來源間歇失敗，檢查主機提供的解析器清單與容器 `/etc/resolv.conf`。失效解析器可能讓不同次請求輪流逾時，並不是權杖一定錯誤。修正主機或 Docker DNS 設定後，確認容器已使用新的清單，再重新檢查來源。一般上游名稱會在收到請求時解析；改用 IP 只能協助定位，不能替代修正 DNS。

| 主機位置 | 內容 |
|---|---|
| `data/npc.sqlite`、`data/keys/master.key` | 資料庫與解密主金鑰，須配對保存。 |
| `data/certs/`、`data/acme/` | 憑證、私密金鑰、ACME 帳號與驗證資料。 |
| `data/crowdsec/` | CrowdSec 狀態、規則庫與認證。 |
| `data/geoip/`、`data/trusted-proxies/` | GeoIP 與代理範圍快取。 |
| `data/nginx/`、`data/logs/` | 產生的 nginx 設定與獨立存取紀錄。 |
| `data/backups/` | 還原前保留資料與失敗還原資料，不是自動備份庫。 |

容器的 `/run` 與 `/tmp` 為暫存檔案系統，重新建立容器後不保留。所有持久資料依預設 Compose 存放於 `./data`；搬移時須同時維持 UID/GID 與私有檔案權限。
