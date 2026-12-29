[繁體中文](../08-operations.md) | English

# 08 Upgrades and operations

[Contents](README.md) · [Previous](07-backup-restore.md) · [Next: Troubleshooting](09-troubleshooting.md)

## Upgrade the image

1. Read the release notes of the target version, write down the current image tag, and make a [backup](07-backup-restore.md) first.
2. Download the `compose.yaml` of the new version from GitHub Releases; the image is pulled at startup. For an offline host, also download the image tar and load it with `docker load -i menshen-<tag>-linux-amd64.tar`.
3. In the installation directory, replace the old `compose.yaml` with the new one and merge your own changes to ports, mounts and `.env`; keep the existing `data/`. If you already use the current Compose file, you can also just change the version in `image:`. When you upgrade from v0.3.1 or earlier, switch to the new Compose file (the image has a new name; in v0.2.1 and earlier, the ports inside the container were different too). Start the new version:

```sh
docker compose up -d
docker compose logs --tail=100 npc
curl -fsS http://localhost:81/healthz
```

4. Check the logs, the health information and your websites, and confirm the version, nginx, CrowdSec and the result of applying the configuration. When you no longer need the old image, remove it with `docker image rm ghcr.io/evanlin1704/menshen:<old-tag>` (the image is named `menshen` from v0.2.8 to v0.3.1, and `nginx-proxy-control` before that).

For detailed commands and a `sed` example, see the [installation and upgrade instructions](../../../release/README.md#english).

Database migrations run automatically at startup. An upgrade changes the data format, so the old image may not be able to read the new data. To go back to an earlier version, you need a compatible image and a complete copy of the data from before the upgrade. Restoring a backup also checks that the migrations are compatible.

## Logs and health status

`docker compose logs npc` shows the container output of Menshen, nginx and CrowdSec. Server logs and original API errors are always in English. nginx also writes `/data/logs/nginx-access.log` for CrowdSec; it is rotated when it exceeds 64 MiB, and one previous file (`.1`) is kept. Requests that CrowdSec or the WAF stopped have status 444 in this file, so that they do not count twice towards a ban; the status the visitor received is in the **Access log** page. IP anonymization can be turned on for the JSON access logs, but the separate log for CrowdSec must keep the real addresses.

Open `/healthz` on the same origin as the admin UI, for example `http://<server>:81/healthz`. The response contains the version, the process uptime, and the state of nginx and CrowdSec. **HTTP 200 and `status: "ok"` only mean that the control plane responds. You still have to check `nginx.running`, `running` and `lapi` of CrowdSec, and your actual websites.**

The **Dashboard** shows the state of the control plane, nginx and security. The **Audit log** can be filtered by actor, action, object and time. If you see **Configuration drift detected**, the generated configuration differs from what is expected. Find out where the change came from, then have an administrator apply the configuration again. Do not edit the generated files under `data/nginx/current` directly.

## Startup delay of automatic updates

The often mentioned "5-minute startup delay" is in fact a random delay of **2–5 minutes** after each start of the scheduler. It only affects the automatic application of data; manual operations and checks of the update sources have their own schedules. After the delay, a job still runs only when it is turned on and due, so not all data is updated right away. Do not assume a fault because nothing is updated in the first minute after startup.

The CrowdSec hub is updated every day at the configured hour plus a random offset, GeoIP is checked for a new monthly edition, and Cloudflare is updated about once a week. When you change the settings in **Updates → Policy**, the scheduler is notified; it also checks the settings every ten minutes. You can see the results in the **Audit log** and in **Notifications**. Menshen never pulls or replaces its own image through the Docker socket.

## DNS and data locations

If the update sources fail intermittently, check the list of resolvers provided by the host and `/etc/resolv.conf` in the container. A resolver that no longer works can make some requests time out and others succeed, so the token is not necessarily wrong. After you correct the DNS settings of the host or Docker, confirm that the container uses the new list, then check the sources again. Upstream names are normally resolved when a request arrives. Using an IP address instead helps to locate the problem, but does not replace fixing DNS.

| Location on the host | Content |
|---|---|
| `data/npc.sqlite`, `data/keys/master.key` | The database and the master key that decrypts its credentials; always keep them together. |
| `data/certs/`, `data/acme/` | Certificates, private keys, ACME account and challenge data. |
| `data/crowdsec/` | CrowdSec state, hub items and credentials. |
| `data/geoip/`, `data/trusted-proxies/` | GeoIP and proxy range caches. |
| `data/nginx/`, `data/logs/` | Generated nginx configuration and separate access logs. |
| `data/backups/` | Data kept from before a restore and data of failed restores; not an automatic backup store. |

`/run` and `/tmp` in the container are temporary file systems and are lost when the container is recreated. With the default Compose file, all persistent data is in `./data`. When you move it, keep the UID/GID and the private file permissions.
