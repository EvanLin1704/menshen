[繁體中文](../09-troubleshooting.md) | English

# 09 Troubleshooting

[Contents](README.md) · [Previous](08-operations.md) · [Next: AI assistant (MCP)](10-ai-assistant.md)

First confirm the image version and the Compose file you are using, then look at `docker compose logs npc`. The error messages quoted here are the server's original English text; the interface shows them in its own language.

## Cannot reach the admin UI

The address of the admin UI is `http://<server>:81`; this port does not use HTTPS. If the browser shows `SSL_ERROR_RX_RECORD_TOO_LONG` (Firefox) or `ERR_SSL_PROTOCOL_ERROR` (Chrome), the address was opened with `https://`, either typed or completed by the address bar from an earlier https entry. Type the full `http://` address. This error also tells you that the port is reachable and Menshen is answering. Otherwise, check that the container started, that no other service uses the mapped port, and that the host firewall allows your admin network.

By default, Compose publishes the admin UI on all network interfaces. When you upgrade from v0.2.1 or earlier, you must switch to the new `compose.yaml` (the ports inside the container have changed to 80, 443 and 81); old mappings such as `80:8080` no longer connect. To allow only connections from the host itself, use `127.0.0.1:81:81`; do not just change the listen address inside the container. If the HTTPS connection to the admin host fails, check the domain, the certificate, the allowed IPs and mTLS separately. The direct admin port is not affected by the admin host settings.

## First setup and administrator account

If the setup page appears unexpectedly after an upgrade, first confirm that Compose mounts the original `./data` and that the directory permissions and UID/GID are correct. Keep the original data and do not create a new account, or it may look as if the old settings were lost.

## A proxy host returns 502

Check that the host is enabled and the domain is correct. From the network Menshen runs in, check the upstream name, the destination port and whether it uses HTTP or HTTPS. `localhost` means the Menshen container itself. Containers that you address by name must be on a Docker network that Menshen can reach, and a name that resolves does not mean that the service is listening on that port.

Menshen normally resolves upstream names when a request arrives. DNS results are cached for 30 seconds, and lookups time out after 5 seconds. If the upstream was only just created, wait a moment and try again; if the error persists, check `/etc/resolv.conf` in the container and the nginx errors. A name that cannot be resolved for one upstream should not take all hosts down. If you have just saved the settings, first check whether applying them failed or was **rolled back**; what is stored in the database is not necessarily what is being served.

## The health check shows Down, but the website opens

The check connects directly from Menshen to the **Forward host** and **Forward port**; it does not go through the public domain. First read the reason in the host list. A 5xx status code means that the check path returned an error; choose a **Check path** that responds normally. If the host name was not found or the connection failed, check the upstream name, the Docker network and the port as described in the previous section. After you fix and save the host, it is checked again immediately.

## A certificate request or renewal fails

Open the certificate in **Certificates** to see the error, the last attempt and the next check. HTTP-01 requires that the public A/AAAA records of all domains lead to this proxy and that public TCP port 80 is forwarded to port 80 of the container. The Force SSL option does not block the validation path. For wildcards, or when port 80 cannot be opened, use Cloudflare DNS-01.

For DNS-01, check that the Cloudflare token has permission for the target zone, and check outbound connections to the API and to DNS. A successful token test only means that the token is valid; it does not prove that it may edit DNS. For custom certificates, check that the private key matches and is not encrypted, and check the SANs and the validity period. Custom certificates are not renewed automatically; if you want automatic renewal, request new ACME certificates instead.

## An update source fails or the GitHub quota is used up

Open **Updates → Sources** to see which source failed and its last error. For `HTTP 401 from the source`, check the credentials first. For `Network or DNS failure`, check DNS on the host and in the container. For `Response validation failed`, give the source name and the time to the maintainers; it does not mean that there are no advisories.

If you see `GitHub API rate limit exhausted (store a token under Updates → Policy)`, store a valid token in **Updates → Policy** or wait for the next check. Other tools behind the same public IP share the anonymous quota, and checking again and again may use it up sooner. When a rate limit is recognized, the next check is scheduled for the reset time and does not count as another consecutive failure. NVD also works without a key, only with longer intervals between requests.

## A notification did not arrive

First send a test from **Notifications → Channels**, then look at the **Delivery log**. If the test fails, check the Telegram bot token, the chat ID and the optional thread ID, or the SMTP host, port, TLS, credentials and recipients. Confirm that the container can make outbound connections.

If the test works but an event does not arrive, check that the channel is enabled, and check its severity threshold and event routing. Events below the threshold are not added to the daily digest, and event types that are turned off are not sent. Also check the digest hour, the quiet hours, `TZ`, and the global switches for the WAF digest and login anomalies. Repeated events are merged and only their count increases, so they may not be sent again. An administrator can retry queued or failed deliveries; sent ones cannot be retried.

## Restoring a backup fails or keeps waiting for the restart

Confirm that the file is not larger than 64 MiB and the passphrase is correct, and use the password of the current administrator of the target instance. `Backup file is invalid or the passphrase is wrong` can also mean that the file is damaged or its migrations are not compatible; the version name alone does not tell you.

While the page is waiting, check the container log and `/healthz` first. HTTP 200 may still come from the old process and does not prove that the restart has happened. After a successful restore, use the account from the backup and check whether the admin domain has changed. If applying the backup failed, look at `data/backups/pre-restore-*` and `data/backups/failed-restore-*`. If the log asks for manual recovery, keep this data and hand it to a maintainer. Do not delete the data directory to try again; the full procedure is in [Backup and restore](07-backup-restore.md).

## The container keeps restarting

Find the first startup error in the container log. Common causes are: `./data` or a temporary directory is not writable, `PUID`/`PGID` do not match the owner, the database integrity check or a migration fails, the initial certificate and key do not form a pair, or restore recovery stopped the startup.

Fix the logged cause first and keep the data. Rebuilding the image does not repair the permissions of the data directory. If the log shows `Cannot write data/run layout`, run `docker compose down` and `sudo chown 1000:1000 data` in the installation directory (use your values if you set `PUID` and `PGID`), then `docker compose up -d`. If only the nginx or CrowdSec subprocess restarts, the counters in `/healthz` and the events in **Notifications** help to tell them apart. A responding control plane still does not mean that your websites are back.
