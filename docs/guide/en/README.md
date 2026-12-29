[繁體中文](../README.md) | English

# Menshen user guide

This guide covers [v0.4.0](../../releases/v0.4.0.md#english). Page names are the ones you see in the interface. For the changes in each version, see the [release notes](../../releases/).

1. [Installation and first setup](01-installation.md): Compose, ports, data directory, administrator and sign-in protection.
2. [Proxy hosts and other hosts](02-hosts.md): proxying, redirects, 404, streams, access lists and upstream DNS.
3. [Certificates](03-certificates.md): HTTP-01, Cloudflare DNS-01, custom certificates, client CAs and renewal.
4. [Security and WAF](04-security.md): CrowdSec, blocklist, allowlist, alerts, exclusions, GeoIP and the admin host.
5. [Updates and notifications](05-updates-notifications.md): inventory, sources, advisories, notification channels and automatic data updates.
6. [Metrics](06-metrics.md): traffic, blocked requests, summary per host and approximate p95.
7. [Backup and restore](07-backup-restore.md): encrypted backups, restoring to a new instance and what to do when it fails.
8. [Upgrades and operations](08-operations.md): changing the image, database migrations, logs, health and DNS.
9. [Troubleshooting](09-troubleshooting.md): problems with the admin UI, 502, certificates, sources, notifications, restores and restarts.
10. [AI assistant (MCP)](10-ai-assistant.md): use your own AI tool to look up settings, find out why a request was blocked and propose changes (since v0.2.8).

Administrators (`admin`) can change every setting. Operators (`operator`) manage the hosts, certificates, DNS credentials and access lists they own. Viewers (`viewer`) can only read. Backup, global settings and advanced nginx configuration need an administrator.

Run all Compose commands in this guide in the installation directory (for example `/opt/npc`).

[Back to the project README](../../../README.md)
