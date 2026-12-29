[繁體中文](../06-metrics.md) | English

# 06 Metrics

[Contents](README.md) · [Previous](05-updates-notifications.md) · [Next: Backup and restore](07-backup-restore.md)

## View traffic

Open **Metrics** and select a time range and either all hosts or a single host; the data loads right away. The default range is `24h`; you can choose `1h`, `24h`, `7d` or `30d`. The dashboard also shows a metrics summary. Every chart can be shown as a table to check the exact times and values.

| Range | Interval |
|---|---|
| `1h` | 1 minute |
| `24h` | 5 minutes |
| `7d`, `30d` | 1 hour |

nginx provides its counters once a minute, and the first reading only sets the baseline, so data usually appears after about two minutes. The page does not refresh by itself; wait, then refresh it manually. The most recent five-minute or hourly interval may still be incomplete.

## Which requests are counted

Metrics cover HTTP requests that pass through nginx: number of requests, 4xx and 5xx responses, bytes sent, distribution of request times, and bouncer activity. This includes proxy hosts, redirection hosts, 404 hosts, the default site, and the admin host when it is reached through nginx. Control plane traffic that goes directly to port 81, TCP/UDP streams, internal sampling reads and nginx subrequests are not counted.

The per-host summary lists requests, 5xx ratio, **Stopped**, bytes sent, approximate p95 and a small traffic trend chart. Bytes are taken from nginx `$bytes_sent`, which includes response headers. Host IDs carry the host type, for example `proxy:1`, `redirection:1` or `dead:1`; `0` covers the default site and the built-in nginx admin server. Deleted hosts keep their history and are shown by ID.

## What "Stopped" means

**Stopped** counts only requests that the CrowdSec bouncer ended: bans, captchas and AppSec blocks. It is not the total of all 403 and 429 responses. Responses from access lists, GeoIP or request rate limits do not necessarily carry the bouncer's mark.

A stopped request can also count as 4xx or 5xx, and captcha responses are included. Do not add these lines together to get a total of unique requests.

## p95 and data limits

p95 is estimated from request time buckets and shows the upper bound of the bucket that contains the 95th percentile: 50, 100, 250, 500, 1,000, 2,500 or 5,000 milliseconds. Values beyond the last bucket are shown as `> 5,000 ms`. This is the full nginx request time, not only the processing time of the upstream. When data is combined, the distributions are merged first and p95 is calculated afterwards; the p95 values of the hosts are never averaged.

A gap in a chart means that no sample was taken; only zero traffic in a valid sample is a real zero. When the nginx counters are reset, the difference is calculated anew; when the control plane restarts, it sets a new baseline. Traffic that accumulates while sampling is interrupted may be recorded in the minute in which sampling resumes, so the per-minute distribution during the interruption cannot be recovered. These figures are suited to watching trends, not to tracking individual transactions or billing.

Per-minute data is kept for 48 hours; older data is combined into hourly data and kept for about 30 days. Metrics store no IP addresses, request paths or User-Agent values, and they do not offer a search through individual requests.

## Access log: look up every connection

The dashboard and the Metrics page show only totals. To find out who connected to which website, when, and with what result, open **Access log** in the left menu:

- **HTTP requests**: time, source IP and country, website, method and path, status code, size and duration. Requests blocked by CrowdSec or the WAF are marked **Blocked**. Select an entry to see all details (user agent, referer, TLS, upstream status). From there, use "Only this address" or open the security alerts for that IP.
- **TCP/UDP streams**: source, stream, protocol, status, traffic and duration of every stream connection. A connection appears only after it has ended; a UDP session counts as ended after the idle timeout (10 minutes by default).
- Filter by source IP or range, website or stream, time, status code, "Blocked only" and keyword. The newest entries come first; select **Load more** to go further back. New connections appear within about 5 seconds.
- **Log settings** (administrators): on or off, retention in days (7 by default, at most 90) and size limit (1 GiB by default). The logs are stored in `./data/logs/access/` and rotated every day or every 128 MiB. When the retention or the size limit is exceeded, the oldest files are deleted automatically. Backups do not include the access log. When "Anonymise IP addresses in JSON access logs" is on, the access log also records only the anonymized addresses.
