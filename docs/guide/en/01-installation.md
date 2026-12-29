[繁體中文](../01-installation.md) | English

# 01 Installation and first setup

[Contents](README.md) · [Next: Proxy hosts and other hosts](02-hosts.md)

## Prepare the environment

You need Docker, Compose 2.24.4 or later, and a writable data directory that you keep permanently. The released image is for `linux/amd64`. You do not need to install nginx, CrowdSec or a database separately. Download three files from the [Releases page](https://github.com/EvanLin1704/menshen/releases): the image tar, `compose.yaml` and `README.md`. Or run `gh release download <tag> -R EvanLin1704/menshen`. For the full steps, see the [installation and upgrade instructions](../../../release/README.md#english).

| Purpose | Host port | Container port |
|---|---|---|
| HTTP, ACME HTTP-01 | 80 TCP | 80 |
| HTTPS | 443 TCP | 443 |
| HTTP/3 (QUIC) | 443 UDP | 443 |
| Admin UI | 81 TCP | 81 |

By default, the admin UI is published on all network interfaces and uses unencrypted HTTP. First limit it to your management network in the host firewall, or change the mapping to `127.0.0.1:81:81`. You can set up an HTTPS admin host later, as described in [Security and WAF](04-security.md); this does not close the direct admin port.

## Start

For detailed steps, see the [installation and upgrade instructions](../../../release/README.md#english). Choose a permanent installation directory (for example `/opt/npc`) and copy the downloaded `compose.yaml` there, so that your configuration and `data/` survive upgrades. The image of that version is pulled from `ghcr.io` at startup; on an offline host, run `docker load -i menshen-<tag>-linux-amd64.tar` first. Run the commands below in this directory.

Menshen runs as a non-root user, UID/GID 1000 by default. The first start creates `data/`; the `init` container sets its owner and exits, so the status `Exited (0)` is normal. A `data/` directory that already holds data is not changed. If `data/` should belong to the current user, write `PUID` and `PGID` to `.env` in the installation directory before the first start: `printf 'PUID=%s\nPGID=%s\n' "$(id -u)" "$(id -g)" > .env`.

```sh
docker compose up -d
```

`./data` is mounted at `/data` in the container. It contains SQLite, the certificates, the master encryption key and the CrowdSec state. Keep the whole directory. `TZ: Asia/Taipei` in the Compose file sets the local time for notifications and automatic jobs.

## Create the first administrator

1. Open `http://<server>:81`.
2. Enter an email address, a name and a password. The password must have 10–128 characters and be entered twice.
3. Once the first administrator is created, you are signed in. There is no default account or password.

Until the first administrator exists, anyone who can reach port 81 can create the account. Finish the setup right after `docker compose up -d`, or limit access to port 81 in the firewall until you are done.

## Protect your sign-in

Open the account page from the user menu at the top right. To turn on **Two-step verification**, scan the QR code with your authenticator app or enter the secret, then confirm with the six-digit code. Ten **Recovery codes** are shown only once; keep them in a safe place offline. Each code works only once. If you lose your authenticator, use a recovery code in the verification step when you sign in. To turn off two-step verification, you need your current password and a new authenticator code.

Under **Passkeys** on the account page, register a passkey to sign in with a device PIN, a fingerprint or a security key. You need a browser with WebAuthn support and HTTPS (or localhost); a remote HTTP address with an IP does not qualify. A passkey is tied to the host name where you register it, so set up a permanent HTTPS admin host first. In **Security settings → Admin access**, administrators can choose whether passkeys may replace the password at sign-in. When this is off, a passkey can still be used as the second step after the password.

You also create personal **API tokens** on the account page. The full token is shown only once. You must set an expiry within 365 days. Read and write access are granted separately and cannot exceed your role.

## Language

Menshen supports Traditional Chinese, English and Japanese.

- **First setup**: the setup page follows the language of your browser; you can change it at the bottom of the page. The language in use when you create the administrator becomes the server language.
- **Server language**: change it in **Settings → General → Language**. It sets the language of Telegram and email notifications and the daily digest, and the default language of the sign-in page and the interface.
- **Each browser**: choose another language on the sign-in page, in the top bar or on the account page. The choice is stored only in that browser, takes effect immediately without a reload, and takes precedence over the server setting.
