# Menshen @@VERSION@@ 安裝與升級說明

繁體中文 | [English](#english)

下載 `compose.yaml` 後以 Compose 啟動，映像會自動從 GitHub Container Registry（`ghcr.io`）下載；無法連網的主機可改用映像 tar 離線安裝。
所有資料保留在固定安裝目錄的 `data/`，不需要自行建置映像或登入映像倉庫。

主機需要 Docker、Compose **2.24.4 以上**與 `linux/amd64`。
請確認 80 TCP、443 TCP/UDP 與 81 TCP 未被其他服務占用，並準備可持續保留的可寫入目錄。
不必另外安裝 nginx、CrowdSec 或資料庫。

## 下載

從 [Release 頁面](https://github.com/EvanLin1704/menshen/releases/tag/@@VERSION@@)
下載以下檔案，放在同一個下載目錄；主機能連線到 `ghcr.io` 時，不需要下載映像 tar：

| 檔案 | 用途 |
|---|---|
| `menshen-@@VERSION@@-linux-amd64.tar` | 離線安裝用的映像，以 `docker load` 載入。 |
| `compose.yaml` | 固定為 @@VERSION@@ 的正式環境設定。 |
| `README.md` | 本使用說明。 |

也可用 GitHub CLI 一次下載全部檔案：

```sh
gh release download @@VERSION@@ -R EvanLin1704/menshen
```

以下載入與複製指令，先在該下載目錄執行。

## 首次安裝

離線安裝時先載入映像 tar；主機能連線到 `ghcr.io` 時可略過，啟動時會自動下載：

```sh
docker load -i menshen-@@VERSION@@-linux-amd64.tar
```

選定固定安裝目錄，例如 `/opt/npc`，讓 `compose.yaml`、`.env` 與 `data/` 跨版本保留。
先由管理員建立該目錄，並將擁有者設為日後執行 Compose 的主機使用者：

```sh
sudo mkdir -p /opt/npc
sudo chown "$(id -u):$(id -g)" /opt/npc
cp compose.yaml /opt/npc/compose.yaml
cd /opt/npc
```

Menshen 以非 root 使用者執行，預設為 UID/GID 1000。若要讓 `data/` 歸目前使用者所有，在第一次啟動前寫入 `.env`（選用）：

```sh
printf 'PUID=%s\nPGID=%s\n' "$(id -u)" "$(id -g)" > .env
```

啟動：

```sh
docker compose up -d
```

第一次啟動時會自動建立 `data/`，並由 `init` 容器設定擁有者。`init` 執行完就結束，狀態顯示 `Exited (0)` 是正常的；已有資料的 `data/` 不會變更。

開啟 `http://<server>:81`，輸入電子郵件、名稱與 10–128 個字元的密碼，建立第一位管理員。
沒有預設帳號或密碼。第一位管理員建立前，任何能連到 81 連接埠的人都能建立帳號，因此請在 `docker compose up -d` 後立即完成設定，或在完成前透過防火牆限制 81 的存取。
`compose.yaml` 的映像固定為 @@VERSION@@，不會自動換成其他版本。

## 連接埠與管理介面

正式設定將 HTTP 發布至 80、HTTPS/QUIC 發布至 443 TCP/UDP，管理介面則發布至所有介面的 81 TCP。
81 使用明文 HTTP，請先在防火牆只允許管理網路連入。
網址必須以 `http://` 開頭；瀏覽器若顯示 `SSL_ERROR_RX_RECORD_TOO_LONG`（Firefox）或 `ERR_SSL_PROTOCOL_ERROR`（Chrome），表示它改用了 `https://`，請手動輸入完整的 `http://<server>:81`。
若只允許本機，可將 `compose.yaml` 的管理連接埠改成 `127.0.0.1:81:81`。
也可透過**安全設定 → 管理介面**提供 HTTPS，搭配憑證、WAF、IP 白名單與選用的用戶端憑證。
管理主機不會關閉直接管理連接埠；通行金鑰需要 HTTPS 或 localhost。

## 升級

先閱讀目標版本的發行說明，並記下目前映像標籤。
由管理員在**備份**頁面下載加密備份並另存備份密語；操作說明見使用指南第 07 章。
也可以先停止容器，再把完整的 `data/` 複製到另一個受保護的位置：

```sh
cd /opt/npc
docker compose stop
cp -a data "data.before-upgrade-$(date +%Y%m%d-%H%M%S)"
```

下載新版本的檔案。離線安裝時，在下載目錄載入新映像；主機能連線到 `ghcr.io` 時可略過：

```sh
docker load -i menshen-@@VERSION@@-linux-amd64.tar
```

以新版 `compose.yaml` 取代安裝目錄中的檔案時，請合併自己調整的連接埠與掛載。
從 v0.3.1 以前的版本升級時，請改用新版 `compose.yaml`：映像名稱已改變，舊檔案也不會自動下載映像。v0.2.1 以前的版本另有容器內連接埠的變更（改為 80、443、81）。
已使用新版 Compose 時，後續升級也可回到固定安裝目錄，只更新 `image:` 的版本：

```sh
cd /opt/npc
sed -i 's|^    image:.*|    image: ghcr.io/evanlin1704/menshen:@@VERSION@@|' compose.yaml
docker compose up -d
docker compose logs --tail=100 npc
curl -fsS http://localhost:81/healthz
```

保留原本的 `data/` 和 `.env`。確認 `/healthz` 顯示新版本，檢查 nginx、CrowdSec 與實際網站回應。
映像名稱在 v0.2.7 以前是 `nginx-proxy-control`，v0.2.8 到 v0.3.1 是 `menshen`，之後是 `ghcr.io/evanlin1704/menshen`；資料與設定不變。
資料庫遷移會在啟動時執行；退版需要升級前的備份，不能只換回舊映像。
若使用加密備份還原，請依第 07 章先建立相容的執行個體，再透過備份頁面還原。

## 選用：網路入侵偵測（IPS）

映像檔內含 Suricata，可監看進出 Menshen 的所有流量（包括串流轉發），用 ET Open 規則偵測攻擊，嚴重告警會由 CrowdSec 自動封鎖來源 IP。IPS 預設關閉：`ips` 容器會一起啟動，但只在待命。需要時由管理員在**安全設定 → IPS** 按「開啟 IPS」，約需額外 500 MB 記憶體，建議主機至少 2 GB。

`ips` 容器以 root 執行，但只能存取 `data/suricata`，並只取得監看網路需要的權限；Menshen 主容器仍以非 root、不具特權的方式執行。
從 v0.3.1 以前的版本升級時，請改用新版 `compose.yaml`，之後不必再加 `--profile ips`；升級前已在使用 IPS 的安裝會維持開啟。

## 日常操作

在固定安裝目錄執行：

```sh
cd /opt/npc
docker compose logs -f --tail=100 npc
docker compose restart npc
docker compose down
docker compose up -d
```

`docker compose down` 停止並移除容器，會保留主機上的 `data/`。
請保留完整資料目錄，包含 SQLite、憑證、主金鑰與 CrowdSec 狀態。

## 授權與原始碼

Menshen 採 AGPL-3.0-only 授權，原始碼在 https://github.com/EvanLin1704/menshen ，授權全文在映像檔內的 `/usr/share/licenses/menshen/LICENSE`。

映像檔內含以 GPL 或 LGPL 授權的元件（例如 Suricata 與 JavaScriptCore），皆未經修改。每個版本自最後一次提供下載起至少三年內，任何人都可以索取該版本這些元件的完整原始碼，只收取實際提供的成本。索取方式：在 https://github.com/EvanLin1704/menshen/issues 提出 issue 並註明版本。元件清單與完整說明在映像檔內的 `/usr/share/licenses/SOURCE-OFFER.md`。

## 更多文件

完整[使用指南](https://github.com/EvanLin1704/menshen/tree/main/docs/guide)
包含主機設定、憑證、安全防護、監控、備份還原與疑難排解。

---

## English

**Menshen @@VERSION@@ installation and upgrade instructions**

Download `compose.yaml` and start it with Compose; the image is pulled from the GitHub Container Registry (`ghcr.io`) automatically. For hosts without internet access there is an image tar for offline installation.
All data stays in `data/` in a fixed installation directory. You do not need to build the image or sign in to a registry.

The host needs Docker, Compose **2.24.4 or later** and `linux/amd64`.
Make sure that no other service uses 80 TCP, 443 TCP/UDP and 81 TCP, and prepare a writable directory that will be kept permanently.
You do not need to install nginx, CrowdSec or a database separately.

### Download

From the [release page](https://github.com/EvanLin1704/menshen/releases/tag/@@VERSION@@),
download these files into the same download directory. If the host can reach `ghcr.io`, you do not need the image tar:

| File | Purpose |
|---|---|
| `menshen-@@VERSION@@-linux-amd64.tar` | The image for offline installation, loaded with `docker load`. |
| `compose.yaml` | The production configuration, fixed to @@VERSION@@. |
| `README.md` | These instructions. |

You can also download all files at once with the GitHub CLI:

```sh
gh release download @@VERSION@@ -R EvanLin1704/menshen
```

Run the load and copy commands below in that download directory first.

### First installation

For an offline installation, load the image tar first. If the host can reach `ghcr.io`, skip this step; the image is pulled at startup:

```sh
docker load -i menshen-@@VERSION@@-linux-amd64.tar
```

Choose a fixed installation directory, for example `/opt/npc`, so that `compose.yaml`, `.env` and `data/` are kept across versions.
Create the directory as an administrator and make the host user who will run Compose its owner:

```sh
sudo mkdir -p /opt/npc
sudo chown "$(id -u):$(id -g)" /opt/npc
cp compose.yaml /opt/npc/compose.yaml
cd /opt/npc
```

Menshen runs as a non-root user, UID/GID 1000 by default. If `data/` should belong to the current user, write this to `.env` before the first start (optional):

```sh
printf 'PUID=%s\nPGID=%s\n' "$(id -u)" "$(id -g)" > .env
```

Start it:

```sh
docker compose up -d
```

The first start creates `data/`, and the `init` container sets its owner. `init` exits when it is done, so the status `Exited (0)` is normal. A `data/` directory that already holds data is not changed.

Open `http://<server>:81`, enter an email address, a name and a password of 10–128 characters, and create the first administrator.
There is no default account or password. Until the first administrator is created, anyone who can reach port 81 can create an account. Complete the setup right after `docker compose up -d`, or restrict access to port 81 with a firewall until it is done.
The image in `compose.yaml` is fixed to @@VERSION@@ and never changes to another version by itself.

### Ports and admin UI

The production configuration publishes HTTP on 80, HTTPS/QUIC on 443 TCP/UDP, and the admin UI on 81 TCP on all interfaces.
Port 81 uses plain HTTP, so first allow only your admin network in the firewall.
The address must start with `http://`. If the browser shows `SSL_ERROR_RX_RECORD_TOO_LONG` (Firefox) or `ERR_SSL_PROTOCOL_ERROR` (Chrome), it used `https://` instead; type the full address `http://<server>:81`.
To allow only the host itself, change the admin port in `compose.yaml` to `127.0.0.1:81:81`.
You can also serve the admin UI over HTTPS through **Security settings → Admin access**, with a certificate, the WAF, a list of allowed IPs and optional client certificates.
The admin host does not close the direct admin port. Passkeys need HTTPS or localhost.

### Upgrade

Read the release notes of the target version first, and write down the current image tag.
As an administrator, download an encrypted backup on the **Backup** page and store its passphrase separately; see chapter 07 of the user guide.
Alternatively, stop the container and copy the complete `data/` to another protected location:

```sh
cd /opt/npc
docker compose stop
cp -a data "data.before-upgrade-$(date +%Y%m%d-%H%M%S)"
```

Download the files of the new version. For an offline installation, load the new image in the download directory; if the host can reach `ghcr.io`, skip this step:

```sh
docker load -i menshen-@@VERSION@@-linux-amd64.tar
```

When you replace the `compose.yaml` in the installation directory with the new one, merge your own changes to ports and mounts.
When you upgrade from v0.3.1 or earlier, switch to the new `compose.yaml`: the image has a new name, and the old file does not pull images. In v0.2.1 and earlier, the ports inside the container were different too (now 80, 443 and 81).
If you already use the current Compose file, you can also upgrade by going back to the installation directory and changing only the version in `image:`:

```sh
cd /opt/npc
sed -i 's|^    image:.*|    image: ghcr.io/evanlin1704/menshen:@@VERSION@@|' compose.yaml
docker compose up -d
docker compose logs --tail=100 npc
curl -fsS http://localhost:81/healthz
```

Keep the existing `data/` and `.env`. Confirm that `/healthz` shows the new version, and check nginx, CrowdSec and your actual websites.
The image is named `nginx-proxy-control` up to v0.2.7, `menshen` from v0.2.8 to v0.3.1, and `ghcr.io/evanlin1704/menshen` after that. Data and settings stay the same.
Database migrations run at startup. To go back to an earlier version you need a backup from before the upgrade; switching back to the old image is not enough.
To restore from an encrypted backup, first create a compatible instance as described in chapter 07, then restore on the Backup page.

### Optional: network intrusion detection (IPS)

The image includes Suricata, which can monitor all traffic to and from Menshen (including streams) and detect attacks with the ET Open rules. For severe alerts, CrowdSec bans the source IP automatically. The IPS is off by default: the `ips` container starts with the others, but it only waits. When you need it, an administrator clicks "Turn on the IPS" in **Security settings → IPS**. It then needs about 500 MB of additional memory; a host with at least 2 GB is recommended.

The `ips` container runs as root, but it can only access `data/suricata` and gets only the permissions it needs to monitor the network. The main Menshen container still runs as a non-root user without privileges.
When you upgrade from v0.3.1 or earlier, switch to the new `compose.yaml`; `--profile ips` is then no longer needed. Installations that already used the IPS keep it on.

### Everyday operation

Run these commands in the installation directory:

```sh
cd /opt/npc
docker compose logs -f --tail=100 npc
docker compose restart npc
docker compose down
docker compose up -d
```

`docker compose down` stops and removes the container; `data/` on the host is kept.
Keep the complete data directory, including SQLite, certificates, the master key and the CrowdSec state.

### License and source code

Menshen is licensed under AGPL-3.0-only. The source code is at https://github.com/EvanLin1704/menshen , and the full license text is in the image at `/usr/share/licenses/menshen/LICENSE`.

The image contains components licensed under the GPL or LGPL (for example Suricata and JavaScriptCore), all unmodified. For at least three years after a version was last offered for download, anyone can request the complete source code of these components in that version, for no more than the actual cost of providing it. To request it, open an issue at https://github.com/EvanLin1704/menshen/issues and name the version. The list of components and the full statement are in the image at `/usr/share/licenses/SOURCE-OFFER.md`.

### More documentation

The complete [user guide](https://github.com/EvanLin1704/menshen/tree/main/docs/guide/en)
covers hosts, certificates, security, metrics, backup and restore, and troubleshooting.
