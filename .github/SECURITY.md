# Security policy

## Reporting a vulnerability

Please report vulnerabilities in private: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue.

Include the version (shown on the Updates page and at `/healthz`), what an attacker can do, and the steps to reproduce it. Remove passwords, tokens, private keys and visitor addresses from logs and configuration files first.

Security fixes are made for the latest release only.

Vulnerabilities in nginx, OpenSSL, CrowdSec, Suricata and other bundled components should go to those projects. Report them here if Menshen uses the component in an unsafe way or needs a newer version of it.

---

## 回報安全漏洞

請以私下方式回報：開啟本儲存庫的 **Security** 分頁，選擇 **Report a vulnerability**。請勿建立公開的 issue。

請附上版本（顯示於「更新」頁與 `/healthz`）、攻擊者能做到什麼，以及重現步驟。提供紀錄或設定檔前，請先移除密碼、權杖、私密金鑰與訪客 IP 位址。

安全修正只提供給最新版本。

nginx、OpenSSL、CrowdSec、Suricata 等內含元件的漏洞，請回報給各該專案；若問題出在 Menshen 的使用方式，或需要更新元件版本，請在此回報。
