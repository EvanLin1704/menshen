<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/menshen-lockup-dark.svg">
  <img src="docs/brand/menshen-lockup-light.svg" alt="Menshen" height="56">
</picture>

[繁體中文](README.zh-TW.md) | English

# Menshen

A security-first manager for nginx reverse proxies. It manages websites, certificates and access control in one interface, with HTTP/3, a CrowdSec WAF with CVE virtual patching, optional network intrusion detection, and notifications about component updates and vulnerabilities built in. The whole system is one Docker image that runs as a non-root user. Every server works on its own; no external database or central server is needed.

The repository, the image and the release files are named `menshen`; the Compose service and the paths inside the container use the short name `npc`. Up to v0.2.7, the image and the release files are named `nginx-proxy-control`.

## Main features

- Proxy hosts, redirections, 404 hosts and TCP/UDP streams; access lists and custom locations
- Let's Encrypt certificates (HTTP-01, Cloudflare DNS-01), custom certificates and client certificates (mTLS)
- CrowdSec WAF: OWASP CRS, CVE virtual patching, separate tuning for each website, exclusions for false positives, GeoIP country rules and a live map
- Optional network intrusion detection (Suricata), switched on in the admin UI, that bans the source of severe alerts automatically
- Health checks: a Telegram or email notification when a website or TCP service goes down and when it comes back
- Access log, metrics, encrypted backup and restore
- AI assistant (MCP): use your own AI tool to find out why a request was blocked and to propose changes; they take effect only after an administrator approves them
- Notifications about component updates and vulnerabilities (Telegram, email)
- Interface and notifications in Traditional Chinese, English and Japanese

## Installation

The current version is [v0.4.0](docs/releases/v0.4.0.md#english). It supports `linux/amd64` and needs Docker with Compose 2.24.4 or later. Download `compose.yaml` from [GitHub Releases](https://github.com/EvanLin1704/menshen/releases) into a permanent installation directory and start it; the image is pulled automatically:

```sh
mkdir -p data
docker compose up -d
```

After startup, open `http://<server>:81` and create the first administrator. For data directory permissions, offline installation and upgrades, see the [installation and upgrade instructions](release/README.md#english).

## Security notes

- The admin UI (port 81) uses HTTP and is open on all network interfaces. Restrict who can reach it with a firewall, change the mapping to `127.0.0.1:81:81`, or set up HTTPS in **Security settings → Admin access**.
- Until the first administrator is created, anyone who can reach port 81 can create an account. Complete the setup right after startup.
- All data is in `./data`. When you upgrade or move the installation, keep the whole directory and download an encrypted backup first.

## Documentation

- [User guide](docs/guide/en/README.md): installation, hosts, certificates, security, notifications, backup, upgrade and troubleshooting
- [Release notes](docs/releases/): changes in each version and what to know before upgrading
- [Installation and upgrade instructions](release/README.md#english): included with every release

## License

Copyright (C) 2026 Evan Lin. Menshen is licensed under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only): you may use, modify and distribute it freely, but if you distribute a modified version or offer it as a network service, you must provide its complete source code under the same license. This software comes without any warranty.

For the licenses of third-party components, see [THIRD_PARTY.md](THIRD_PARTY.md), [image/THIRD_PARTY.md](image/THIRD_PARTY.md) and [image/THIRD_PARTY-crowdsec.md](image/THIRD_PARTY-crowdsec.md). IP geolocation data is provided by [DB-IP](https://db-ip.com/) under the [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) license.
