<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/menshen-lockup-dark.svg">
  <img src="docs/brand/menshen-lockup-light.svg" alt="Menshen" height="56">
</picture>

繁體中文 | [English](README.md)

# Menshen 門神

以安全為優先的 nginx 反向代理管理工具。在同一個介面管理網站、憑證與存取控制，並內建 HTTP/3、CrowdSec WAF 與 CVE 虛擬修補、選用的網路入侵偵測，以及元件更新與弱點通知。整套系統是一個以非 root 執行的 Docker 映像，每台伺服器獨立運作，不需要外部資料庫或中央伺服器。

儲存庫、映像與發行檔名稱為 `menshen`；Compose 服務與容器內路徑使用簡稱 `npc`。v0.2.7 以前的映像與發行檔名稱是 `nginx-proxy-control`。

## 主要功能

- 代理主機、轉址、404 主機與 TCP/UDP 串流轉發；存取清單與自訂路徑
- Let's Encrypt 憑證（HTTP-01、Cloudflare DNS-01）、自訂憑證與用戶端憑證（mTLS）
- CrowdSec WAF：OWASP CRS、CVE 虛擬修補、每個網站分別調整、誤判排除、GeoIP 國家限制與即時地圖
- 選用的網路入侵偵測（Suricata），在管理介面開啟，嚴重告警自動封鎖來源
- 健康檢查：網站或 TCP 服務中斷與恢復時，以 Telegram 或電子郵件通知
- 連線紀錄、監控、加密備份與還原
- AI 助理（MCP）：以自己的 AI 工具找出被擋的原因並提出修改，由管理員核准後套用
- 元件更新與弱點通知（Telegram、電子郵件）
- 介面與通知支援繁體中文、英文與日文

## 安裝

目前版本為 [v0.4.0](docs/releases/v0.4.0.md)，支援 `linux/amd64`，需要 Docker 與 Compose 2.24.4 以上。從 [GitHub Release](https://github.com/EvanLin1704/menshen/releases) 下載 `compose.yaml` 放到固定的安裝目錄，再啟動；映像會自動下載：

```sh
mkdir -p data
docker compose up -d
```

啟動後開啟 `http://<server>:81` 建立第一位管理員。資料目錄權限、離線安裝與升級步驟見[安裝與升級說明](release/README.md)。

## 安全須知

- 管理介面（81）使用 HTTP，並開放在所有網路介面。請以防火牆限制來源、改為 `127.0.0.1:81:81`，或在**安全設定 → 管理介面**設定 HTTPS。
- 建立第一位管理員之前，任何連得到 81 的人都能建立帳號，請在啟動後立即完成設定。
- 所有資料都在 `./data`。升級或搬移時請保留整個目錄，並先下載加密備份。

## 文件

- [使用指南](docs/guide/README.md)：安裝、主機、憑證、安全、通知、備份、升級與疑難排解
- [發行說明](docs/releases/)：各版本的變更與升級注意事項
- [安裝與升級說明](release/README.md)：隨每個發行版提供

## 授權

Copyright (C) 2026 Evan Lin。Menshen 採 [GNU Affero 通用公共授權條款第 3 版](LICENSE)（AGPL-3.0-only）：可自由使用、修改與散布，但散布或以網路服務提供修改後的版本時，必須以相同授權提供完整原始碼。本軟體不提供任何擔保。

第三方元件授權見 [THIRD_PARTY.md](THIRD_PARTY.md)、[image/THIRD_PARTY.md](image/THIRD_PARTY.md) 與 [image/THIRD_PARTY-crowdsec.md](image/THIRD_PARTY-crowdsec.md)。IP 地理位置資料由 [DB-IP](https://db-ip.com/) 提供，採 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 授權。
