[繁體中文](../05-updates-notifications.md) | English

# 05 Updates and notifications

[Contents](README.md) · [Previous](04-security.md) · [Next: Metrics](06-metrics.md)

## Read the inventory and new releases

The inventory in **Updates** lists the components in the image, the shipped version, the latest known version, the number of open advisories and the status of the sources. The information comes from the build inventory of the image and from the CrowdSec hub, GeoIP and Cloudflare data at runtime. It is not a vulnerability scan of your upstream applications.

In **Updates → Releases**, you can open the source link and the release notes, and show only newer versions. For nginx, only updates in the stable branch in use are listed as newer. For components on a stable version, prereleases are not treated as an upgrade. A new version in this list does not mean that Menshen has applied it: for the image and runtime programs you only get a notification. To upgrade, see [Upgrades and operations](08-operations.md).

## Sources and checks

**Updates → Sources** shows the last check, the next check, the status and the last error. Administrators can check all sources or a single source immediately; only one check runs at a time. If one source fails, this does not mean that the others failed. By default, sources are checked every six hours. You can set 1–24 hours on the policy page. The schedule has a random offset of about ±20%. The Cloudflare source is checked about once a week.

| Source | Information provided |
|---|---|
| GitHub Releases/Tags | Versions of upstream components on GitHub. |
| Alpine APKINDEX | Package versions of musl, libgcc, libstdc++, ca-certificates and tzdata for the pinned Alpine branch and the matching architecture, including the `-rN` revision. |
| nginx.org, OpenSSL secjson | Official advisories and the affected and fixed version ranges. |
| OSV, NVD | Advisories for the npm, Go and Alpine ecosystems and for C components; each component uses the matching source. |
| CrowdSec hub | Changes to the index and information about virtual patch rules for CVEs. |
| DB-IP, Cloudflare | The monthly GeoIP data edition and the proxy IP ranges. |

Sources that support it are queried with ETag or Last-Modified and can answer 304 when nothing has changed. Requests have a timeout and a size limit. If a response cannot be parsed, it is not treated as "no advisories". The interface shows the following server errors in its own language; logs and API responses keep the original English text:

| Original error | What to do |
|---|---|
| `HTTP 401 from the source` | Check that the token or API key for this source is valid. For other HTTP status codes, the matching number is shown. |
| `GitHub API rate limit exhausted (store a token under Updates → Policy)` | Store a GitHub token in **Updates → Policy**, or wait until the quota resets. Do not start repeated checks. |
| `Rate limited by the source` | The source asks for fewer requests. Wait for the next scheduled check. |
| `Request timed out` | Check the internet connection. After a timeout or network failure, Menshen retries once automatically. |
| `Network or DNS failure` | Check the DNS of the host and the container, the routing and the outgoing connections. |
| `Response validation failed` | The format, content or size of the response does not meet the requirements. Note the source name so that the maintainers can check it. |
| `Check cancelled` | The check was canceled, for example by a shutdown. The data was not updated. |
| `Source request failed` | A general failure of the source. Check the container log and report the source name. |

After a normal failure, the next check is delayed, from about 15 minutes to 1 hour and then gradually longer. Three failures in a row create a source failure event, and a recovery creates a recovery event. If Menshen detects that a quota is used up, it schedules the next check by the reset or retry time and does not add to this failure count.

## GitHub token and NVD API key

Enter and save the credentials for the sources in **Updates → Policy**. The fields are write-only; the page shows only whether a value is stored. Leave a field empty to keep the value; it is removed only if you explicitly select the clear option. The anonymous GitHub quota is limited and shared with other programs behind the same public IP; with a token, you get a larger quota. An NVD key shortens the waiting time between NVD queries; queries also work without a key.

The optional release manifest URL is empty by default; Menshen has no central update server. If you provide your own, it must be an HTTPS host name that public DNS can resolve. Only the default port 443 is allowed. The URL must not point to a private or loopback address, and redirects are not followed.

## Advisory status

In **Updates → Advisories**, filter by severity and status, and read the affected range and the fixed version:

| Status | Meaning |
|---|---|
| Open (`open`) | The shipped version is in the known affected range. |
| **Fixed in image** (`fixed_in_image`) | The version comparison shows that the image already includes the fix named in the advisory. |
| **Not affected** (`not_affected`) | The version can be compared, is not in the affected range and is above all upper bounds. This is not the same as a specific fixed version. These advisories send no notifications. |
| Ignored (`ignored`) | An administrator chose to ignore the advisory, optionally with an end date and a note. This can be undone. Ignoring an advisory does not install a fix. |

Fixed in image and Not affected are determined by the system and cannot be set manually. CVE descriptions and version names from upstream are kept in the original.

## Set up notification channels

Open **Notifications → Channels** and add a Telegram or email channel. For Telegram, enter the bot token, the chat ID and, optionally, the thread ID. Messages are only sent out; there are no bot commands and no incoming webhook. For email, enter the SMTP host, port, encryption, sender, optional user name and password, and the recipients for each severity. The usual choices are 587 with STARTTLS or 465 with implicit TLS. The recipients are selected by the severity of the event. If none are set for it, the recipients of the highest severity are tried; if both are empty, sending fails.

After you save, run a test for each channel; this sends a real message. The bot token and the SMTP password are stored encrypted and are write-only. When you edit a channel, leave the field empty to keep the stored value.

Each channel has its own severity threshold, event routing, **Digest hour** and **Quiet hours**. The channel must be enabled and the event must meet the threshold; the routing then decides whether it is sent immediately, collected in the digest or turned off. **Events below the threshold of the channel do not go into the digest.** To receive low-severity events about new releases, set the threshold to include that severity.

By default, advisories and operational failures are sent immediately, and new releases and hub updates go into the digest. Medium and low-severity advisories that meet the channel threshold are moved to the digest; new CVE patch rules can be raised to immediate. Immediate events that are not `critical` are delayed during quiet hours; `critical` events bypass them. "Service down" from a [health check](02-hosts.md#health-checks) is `critical`. "Service recovered" has low severity, but is delivered in the same way as the down notification, regardless of the threshold and quiet hours. You can turn off both in the event routing. The digest and quiet hours use the `TZ` of the instance. If quiet hours end earlier than they start, they cross midnight; if both times are the same, there are no quiet hours.

## Check deliveries and retry

The events page in **Notifications** records the content of each event and how often it occurred. The **Delivery log** shows, for each channel, the queued, sent and failed deliveries, the number of attempts, the next retry and the error. If an event has no delivery, first check the threshold, the routing and the global notification switches. If the delivery is queued, also check the digest hour and quiet hours.

Menshen delivers at least once and removes duplicates of the same event for the same channel. When a condition repeats, only the number of occurrences may increase; another notification is not guaranteed. After a failure, the waiting time grows from about one minute to one hour, for up to twenty attempts or twenty-four hours. A message may be sent again, so it is not guaranteed that you receive it only once. Administrators can retry queued or failed deliveries: a queued delivery is attempted earlier, and a failed one gets a new set of retries. Sent deliveries cannot be retried.

## Automatic data updates and language

The switches for automatic updates on the policy page control the CrowdSec hub rules, GeoIP, the Cloudflare ranges and the IPS rules. For GeoIP and Cloudflare, the feature must also be enabled in **Security settings → Visitor IP**. The hub and IPS rules are updated every day at the hour you set, with an offset of ±15 minutes. For GeoIP, Menshen checks after the startup delay and then daily whether the known monthly edition needs to be applied. Cloudflare is updated about once a week. Automatic jobs wait 2–5 minutes after startup; they do not run immediately.

Automatic updates use the same validation and rollback as manual ones. The results are written to the **Audit log** as "Automatic CrowdSec hub update", "Automatic GeoIP update", "Automatic Cloudflare trusted proxy update" and "Automatic IPS rules update". Actual changes and failures also create notification events. A job that is canceled by a shutdown or because you turned off the switch is recorded as canceled and does not send a failure notification. A successful check of the sources does not mean that the automatic update succeeded; check both results.

Notifications follow **Settings → General → Language**: Telegram, email and the daily digest all use this language. Messages that are already queued keep their original language. Server logs and original API errors stay in English, and the interface translates what it recognizes. CVE descriptions and version names from upstream are not translated.
