[繁體中文](../02-hosts.md) | English

# 02 Proxy hosts and other hosts

[Contents](README.md) · [Previous](01-installation.md) · [Next: Certificates](03-certificates.md)

## Create a proxy host

1. Open **Proxy hosts**, add a host and enter the domain names it should serve.
2. Choose HTTP or HTTPS as the scheme and enter the **Forward host** and **Forward port**. The host field takes only a name or an IP address, without a scheme, path or port. Enter IPv6 addresses without brackets. If you enter `localhost`, it means the Menshen container itself.
3. Turn on Websockets if the application needs WebSocket. To require a sign-in or apply IP rules, select an **Access list**; the public option applies none.
4. Select an issued **Certificate** that covers all domains, then turn on Force SSL, HTTP/3 and HSTS as needed. HTTP/3 also needs UDP 443 open to the internet. A wildcard certificate covers only one level of subdomains.
5. After you save, check the apply result. Saving the data and applying it to nginx are two separate steps. If the result is failed or **rolled back**, read the `nginx -t` output and fix the problem; the previous configuration may still be in use.

The interface converts internationalized domain names to lowercase ASCII punycode; the API requires them already converted. A host can have up to 100 different domains.

## Custom locations and advanced config

A proxy host can have up to 100 custom locations, each with its own scheme, host and port. Only path prefixes are supported, not regular expressions or nginx location modifiers. The order of the list is kept when you save, but matching follows the location rules of nginx.

Only administrators can edit the advanced config of hosts and locations. A host that already has an advanced snippet can also be changed only by an administrator. Snippets go directly into the nginx configuration, must pass `nginx -t` and are recorded in the audit log. Each snippet can have up to 65,536 UTF-8 bytes. A snippet has the same privileges as root in the container, so use only content you trust.

## Other hosts

| Page | Settings and limits |
|---|---|
| **Redirection hosts** | Enter the source domains, the destination host name, the scheme and the HTTP status code; you can preserve the path. The destination field does not accept a scheme, a path or a port. The status code can be 300, 301, 302, 303, 307 or 308. |
| **404 hosts** | Answer the given domains with 404. A certificate and HTTPS settings are optional. |
| **Streams** | Enter the incoming port, the destination host and port, and choose TCP, UDP or both. You must add the matching `ports` mapping to Compose yourself. Streams do not terminate TLS, and the HTTP WAF and HTTP metrics do not apply to them. For source restrictions, see the next section. |

You can enable or disable hosts in the list. Requests that match no enabled host are handled by the default site in **Settings**. By default, HTTP connections are closed (444) and unknown HTTPS handshakes are rejected; you can change this to a landing page, a 404 or a 301 redirect.

### Restrict the sources of a stream

Set the restrictions on the **Security** tab of the stream editor. They apply to both TCP and UDP. If you forward ports such as SSH, remote desktop or databases, we strongly recommend that you set at least one of them:

- **Allowed sources**: IP addresses or CIDR ranges, one per line, up to 100. If you enter any, only these addresses can connect. If the field is empty, every address can connect.
- **Apply CrowdSec bans** (on by default): addresses banned by CrowdSec, for example for attacking your websites, cannot connect either. Only "Ban" applies; "Captcha" does not apply to streams. Menshen reads the bans every minute and reloads nginx when they change, at most once every 5 minutes. When you add or remove a ban in **Blocklist** or change a stream, it takes effect immediately. A reload does not interrupt open connections.
- **Country rule** (under **GeoIP** in the editor): off, allow only the selected countries, or deny the selected countries. First enable GeoIP and download the database in **Security settings → Visitor IP**; if it is not enabled, the rule is skipped and a message is written to the log. Private and LAN addresses have no country and are never blocked by a country rule. If you allow only Taiwan, for example, you cannot connect while you are abroad; change the rule for that time.

If all three are set, a connection must pass all of them: the address is not banned, is in the allowed sources and passes the country rule. Rejected connections are closed immediately. In the list, streams are marked with the labels "Allowed sources", "Country rule" or "No CrowdSec bans".

## Health checks

Turn on **Health check** in the editor of a proxy host or stream. Menshen then checks the destination every minute and sends one notification when it goes down and one when it recovers, through your enabled [Telegram and email channels](05-updates-notifications.md#set-up-notification-channels). Health checks are off by default.

| Type | How it is checked | What counts as down |
|---|---|---|
| **Proxy host** | Sends a GET request directly to the **Check path** (default `/`) on the forward host. Does not follow redirects or verify the upstream certificate. | Cannot connect, no answer within 10 seconds, or a 5xx status code. 401, 403 and 404 all count as healthy. |
| **Stream** (TCP must be on) | Opens a TCP connection and closes it immediately, without sending data. | Cannot connect, no answer within 10 seconds, or the other side closes the connection immediately. |

- After the first failure, Menshen checks again every 10 seconds and sends a notification only after 3 failures in a row. You receive it about 1–2 minutes after the outage starts. After 2 successful checks in a row, it sends a recovery notification with the length of the outage.
- The list shows **Healthy**, **Down** (with the reason and the start time) or **Checking**. If a host is disabled or its health check is off, it is not checked and sends no notifications.
- Menshen sends no down notifications in the first 2 minutes after it starts, to give services on the same server time to start.
- A service that goes down 3 times within an hour counts as unstable. Its recovery is reported only after 10 healthy minutes in a row, to avoid repeated notifications.

Menshen connects directly to the destination, without passing through the WAF or access lists. This has the following limits:

- It cannot detect that the whole server is down, that the internet connection is lost or that the public DNS is wrong. For this you need monitoring outside the server.
- A TCP check confirms only that the port accepts connections, not that the service works correctly. UDP cannot be checked.
- Separate upstreams of custom locations are not checked.
- MySQL and MariaDB count each check as a failed connection. After 100 in a row without a successful login, they may block the address of Menshen. Increase `max_connect_errors` in the database, or do not turn on the health check for these streams.

## Access lists

First open **Access lists** and create the users for basic authentication (Basic auth) and the IP/CIDR allow or deny rules, which are evaluated in order. Then select the list in the proxy host. If "Satisfy" is set to "Any", passing either the IP rules or basic authentication is enough. If it is set to "All", both must pass. A separate switch controls whether `Authorization` is passed to the upstream.

For an existing user name, leave the password empty to keep the stored one. A new or renamed user needs a new password. Passwords must have 10–128 characters; bcrypt, used for basic authentication, also limits them to 72 UTF-8 bytes. Each list can have up to 1,000 users and 1,000 client rules.

## Upstream names and 502

Menshen resolves normal upstream host names when a request arrives. It uses the DNS servers in `/etc/resolv.conf` of the container; results are valid for 30 seconds, and a lookup times out after 5 seconds. IP addresses and aliases in `/etc/hosts` of the container are still treated as fixed values. This applies to proxy hosts, custom locations, streams and forward auth.

An upstream that has not started yet, or a name that temporarily cannot be resolved, therefore does not prevent Menshen from starting. HTTP 502 means that this request did not get a valid response from the upstream. The cause can be DNS, the network, the port, the HTTP/HTTPS scheme or the upstream itself; see [Troubleshooting](09-troubleshooting.md). It does not mean that all hosts are down.
