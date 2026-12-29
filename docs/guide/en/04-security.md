[繁體中文](../04-security.md) | English

# 04 Security and WAF

[Contents](README.md) · [Previous](03-certificates.md) · [Next: Updates and notifications](05-updates-notifications.md)

## Turn on protection for each host

The image includes CrowdSec and AppSec. First check the state of the processes, LAPI and the bouncer on the **Security** card of the dashboard, then edit the WAF mode of each HTTP host:

| WAF mode | Behavior |
|---|---|
| **Off** | AppSec rules are not checked for this host, but the blocklist still applies. |
| **Detect** | Rule matches are only recorded in the alerts. Requests are not blocked, and the source IP is not banned, however many matches there are. |
| **Block** | A request that reaches the blocking threshold is blocked immediately. Clearly hostile behavior also bans the source IP (see [Automatic bans](#automatic-bans)). |

The WAF is off for new hosts; you must turn it on yourself. You can start with Detect to watch the alerts and false positives, then change to Block. Bans also cover redirection hosts, 404 hosts and the HTTP→HTTPS redirect. The ACME HTTP-01 challenge path stays reachable.

**Security settings → WAF** contains the global paranoia level (1–4), whether requests pass or are denied when AppSec fails, and the inspection limit for request bodies (default 1 MiB, up to 16 MiB). Request bodies over the limit are passed on without body inspection; the URL and headers are still checked. A higher level can cause more false positives. For proxy hosts, you can also turn off body inspection. The WAF does not guarantee that every attack is blocked, and it does not inspect content after a WebSocket upgrade. You still need to patch your upstream applications.

Block mode allows the HTTP methods GET, HEAD, POST, OPTIONS, PUT, PATCH and DELETE, and the methods used by WebDAV/CalDAV: PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK and REPORT. For request bodies, it allows the content types for forms, multipart, XML and JSON, and also `text/plain`, `application/octet-stream` (normal file uploads), tus resumable uploads, git over HTTP, browser CSP reports and `application/x-ndjson`. Other methods are blocked by rule 911100 at every level. Other content types, such as an image, PDF or video sent directly as the request body, are blocked by rule 920420 only from level 2. If necessary, you can exclude the rule ID for the host.

A JSON body with more than 1,000 fields is not blocked for that reason, but only the first 1,000 fields are checked. More than 1,000 form fields or URL parameters are still blocked.

By default, nginx accepts request bodies up to 1 MiB and answers 413 for larger ones, whether or not the WAF is on. For hosts that need large uploads, add `client_max_body_size 0;` (no limit) or a specific size, such as `client_max_body_size 10g;`, on the **Advanced** tab of the proxy host.

## What the WAF protects against

In **Security settings → WAF**, click "WAF protection" to list what the WAF actually checks:

- **Generic attack rules (OWASP CRS)**: 14 categories: request method limits, scanner detection, protocol checks, protocol attacks (such as request smuggling), upload format attacks, local file reading, remote file inclusion, remote command execution, PHP injection, generic code injection, cross-site scripting (XSS), SQL injection, session fixation and Java attacks. For each category you see the number of rules per level, how many run at the current global level, and the hits in the last 24 hours.
- **Virtual patches for known vulnerabilities**: about 200 rules for known vulnerabilities (CVEs) in specific software. You can search them by CVE number or product name. They are always on when a host is set to Detect or Block, whatever its level and categories. The descriptions come from the CrowdSec hub and are in English.
- **Other CrowdSec rules**: general protections from the hub.

CRS works with a score. Each matching rule adds points (critical 5, error 4, warning 3, notice 2), and a request is blocked only when the total reaches the threshold (default 5, which is one critical rule). The level decides which rules run: level N runs the rules of levels 1 to N. The higher the level, the more is blocked and the more false positives you get. Rules 920420 (list of content types) and 941310 (XSS in US-ASCII encoding) belong to level 1 in OWASP CRS. Menshen moves them to level 2, because the first blocks ordinary file uploads and the second mistakes HTML with Chinese text for an attack.

## Fine-tune each website

Edit the proxy host → **Security** → WAF (shown when the mode is Detect or Block):

| Setting | Effect |
|---|---|
| **Strictness** | "Follow the global level" or a level from 1 to 4. Affects only this website. |
| **Blocking threshold** | Default 5, relaxed 10, very relaxed 20 or custom 3–100. A higher number means fewer false positives but weaker protection. |
| **Attack categories checked** | This website is not checked for the categories you clear. For example, you can turn off SQL injection for a static website without a database. |

These settings affect only OWASP CRS; the virtual patches for CVEs still run. We recommend that you watch the alerts in Detect mode first and then adjust for the false positives, instead of relaxing the whole website.

## Ban or captcha

For each proxy host, you can choose a ban or a captcha as the remediation. Before you can select the captcha in a host, set the Cloudflare Turnstile site key and secret in **Security settings → WAF**. The site key can be read; the secret is write-only, and an empty field keeps the stored value.

A ban usually answers with 403. A captcha asks the visitor to complete a challenge. The blocklist and immediate blocks by AppSec are separate records: an alert does not always mean that there is a lasting ban.

### Automatic bans

For hosts in Block mode, the following behavior bans the source IP for 4 hours on all websites and streams. If the remediation of the host is the captcha, the visitor must complete a captcha instead:

- The WAF blocks requests from one source to 10 or more different addresses within a short time (scenario `npc/waf-probing`). The same address with different query parameters counts once.
- The WAF blocks attacks from one source on 2 different known vulnerabilities (CVEs) within one minute (scenario `npc/waf-cve`).

Sending the same blocked request again, for example saving the same article several times, is blocked each time but does not ban the IP. CrowdSec also detects vulnerability scans, malicious user agents, brute force and similar behavior from the access log; those scenarios do not depend on the WAF mode. Private addresses are never banned.

## Check alerts and exclude false positives

Open **Alerts** in the left menu, filter by scenario, source IP or time, and expand the AppSec details to see the rules, the method and the URI. In Block mode, each blocked request creates one alert. For hosts in Detect mode, the scenario of the alert is shown as out-of-band. The alerts page loads at most the newest 500 alerts and tells you when there are more; to find older ones, narrow the list by source IP, scenario or time. CrowdSec keeps alerts for up to 7 days and at most 5,000 of them. A single WAF block appears only in the alerts, not on the blocklist. If a trusted target domain matches a proxy host, that host is shown and preselected for exclusions. Otherwise the host is shown as unknown, and you must select the affected host yourself.

When you have confirmed a false positive, you can exclude the rule for the selected host with one click, or manage exclusions on the **WAF exclusions** tab when you edit the host in **Proxy hosts**. There are four kinds of exclusion: rule ID, rule name, path prefix and **Parameter** (excludes only one parameter, cookie or header, for example `ARGS:comment`, either for a single rule or for all OWASP CRS rules). If the alert shows a "Matched parameter", you can click **Exclude this parameter**. One request often matches several rules at once (for example, `<script>` matches 4 XSS rules). For this reason, the parameter is excluded for all CRS rules by default; if you exclude it for only one rule, the request may still be blocked. Parameter exclusions apply only to OWASP CRS and do not affect the virtual patches for CVEs. You still cannot combine a rule and a path in one condition. A path exclusion has a wider scope, so check it before you apply it. Operators can change exclusions only for their own hosts; administrators can change all of them. Check the apply result after you save.

## Live map

The **Live map** on the dashboard shows on a globe, in real time, which countries connections come from. Countries with connections light up, and the color gets deeper with more connections. Each request stopped by CrowdSec (ban, captcha or WAF block) draws a red line from the source country to the **Server location**. The server location is Taiwan by default. You can change it at the top right of the map; the choice is stored only in the current browser. The globe turns slowly on its own. Drag it with the mouse or use the arrow keys to turn it, and point to a country to see its number of connections and stopped requests.

Beside the map are the countries with the most connections and the latest stopped requests (time, source IP, country, host, method and URL). Click a request to open the alerts page, already filtered by that IP, and see which rule stopped it.

Before you use it:

- The numbers are statistics in the memory of nginx, counted since nginx last started. They return to zero when the container restarts. They are not written to the database, and no history is kept. Only the latest 256 stopped requests are kept.
- The map updates every second while the dashboard is open. It stops reading data when you close the page or switch to another tab, and continues when you return. Up to 8 browser tabs can show the live map at the same time.
- Locations are accurate only to the country. The red lines start at the center of the country, not in the actual city. Private network addresses and addresses that are not in the database are shown as "Unknown" and draw no line.
- You must first enable GeoIP and download the database in **Security settings → Visitor IP**. Otherwise all connections are shown as "Unknown", and a message above the map tells you so.
- If your website is behind Cloudflare or another proxy, make sure to set up the trusted proxies (see the GeoIP section below). Otherwise the source is the address of the proxy, and the map shows the country of its data center.
- Only requests stopped by CrowdSec draw a red line. Requests blocked by a GeoIP country rule, an access list or a rate limit are counted only as connections.
- The map data comes from [Natural Earth](https://www.naturalearthdata.com/) (public domain).

## Network intrusion detection (IPS)

The WAF understands only web requests. The **IPS** (Suricata) watches all traffic to and from Menshen, including TCP/UDP streams, and detects attacks and scans with the free ET Open rules (about 50,000). When it detects a severe alert, CrowdSec automatically bans the source IP for 4 hours, for both websites and streams:

- Priority 1 alerts: the source is banned immediately.
- Priority 2 alerts: the source is banned only after 3 different alerts within 20 seconds.
- Only TCP alerts lead to a ban; UDP alerts are only logged.

The IPS is optional and **off by default**. `docker compose up -d` starts the `ips` container, but it only waits: it does not run Suricata or download rules. When you need the IPS, an administrator clicks "Turn on the IPS" in **Security settings → IPS**. Menshen then downloads the rules and starts Suricata without restarting a container; "Turn off the IPS" stops it. When on, it needs about 500 MB of extra memory (we recommend a host with at least 2 GB).

The same page shows whether it is running, the number of loaded rules, when the rules were updated, the number of inspected packets and the IPS alerts in the last 24 hours. Administrators can click "Update rules now". While the IPS is on, the rules are updated automatically every day together with the CrowdSec hub; you can turn this off under "Automatic data updates" in **Updates → Policy**. New rules replace the old ones only after Suricata has checked them. If they fail to load, the previous rules are restored automatically.

When you upgrade from v0.3.1 or earlier, switch to the new `compose.yaml`; with the old file, the `ips` container starts only with `docker compose --profile ips up -d`. Installations that already used the IPS keep it on.

Before you use it:

- Suricata watches only a copy of the traffic and is not in the forwarding path. If it stops or cannot keep up, websites and streams keep working. However, the first attack packets may already have arrived before the source is banned.
- For encrypted traffic (HTTPS, SSH, remote desktop), the IPS sees only the connection details. It is most effective for plaintext protocols and large scans.
- Private addresses (Menshen itself and upstream services on your LAN) are not banned. If an upstream service uses a public IP, add it to the **Allowlist**, so that it is not banned by mistake when the content of a response triggers an alert.
- IPS alerts and bans appear in **Alerts** and **Blocklist**; the scenario names start with `crowdsecurity/suricata-`.
- The ET Open rules are downloaded on your host and provided by Proofpoint under the license of each rule. Suricata is distributed with the image under the GPLv2 license.

## Blocklist, allowlist and unbanning

**Blocklist** in the left menu shows the addresses that are banned or must pass the captcha. You can filter it by IP/CIDR, type and origin. Administrators can click "Add to blocklist" to add an address for one second to thirty days, and the unban icon in a row to remove it, which takes effect after about 10 seconds. Unbanning removes all bans on that **exact IP or CIDR value**. Each address is listed only once, which does not mean that it has only one ban. If the IP is also covered by a ban on a larger CIDR, you must unban that CIDR too. After unbanning, new malicious traffic can still cause another ban.

In **Allowlist** in the left menu, select an existing list and add an IP/CIDR, a note and an optional expiry. Allowlisted addresses bypass AppSec. The initial list `npc-private` contains the private and loopback ranges, so attacks you test from your management LAN may not trigger a ban. This page manages the entries of a list; you cannot create new lists here. The community blocklist is off by default; you can opt in under **Security settings → CrowdSec**.

Under the hub in **Security settings → CrowdSec**, you can update the index and upgrade the CrowdSec rules. An upgrade uses a snapshot, a reload and a health check, and tries to roll back if it fails. Read the result: `failed` does not mean that the rollback succeeded. For the automatic update policy, see the next chapter.

## GeoIP, Cloudflare real IP and the admin host

First enable GeoIP and download the database in **Security settings → Visitor IP**, then choose the countries to allow or deny in each HTTP host. If the database is missing, country rules are skipped, so check that it is available. The data comes from [DB-IP](https://db-ip.com/); DB-IP Lite is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

If Cloudflare or another proxy is in front of nginx, open **Security settings → Visitor IP**. Trust the Cloudflare ranges and refresh them, or enter the IP/CIDR of your actual proxy, so that bans apply to the real client. By default, no `X-Forwarded-For` is trusted; do not set all sources as trusted proxies. PROXY protocol has its own switch; once it is on, the load balancer in front must send this protocol.

In **Security settings → Admin access**, enter a permanent domain, an issued server certificate that covers it and the allowed IPs/CIDRs. A client CA and HTTP/3 are optional. Save and check the apply result. The admin host always uses the WAF in Block mode and has a request rate limit. If the list of allowed IPs is empty, every address can connect. The direct admin port 81 still works; limit it separately with a firewall or a loopback mapping.

## Language of visitor pages

The language of a visitor cannot be known in advance, so the ban page and the captcha page show Traditional Chinese, English and Japanese together. The default page shown when no proxy host is set up, and the 502/503/504 pages that nginx creates when it cannot reach an upstream service, also show all three languages. Error pages returned by the upstream application itself are not changed.
