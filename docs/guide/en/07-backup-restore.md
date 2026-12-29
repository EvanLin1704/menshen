[繁體中文](../07-backup-restore.md) | English

# 07 Backup and restore

[Contents](README.md) · [Previous](06-metrics.md) · [Next: Upgrades and operations](08-operations.md)

## Download a backup

As an administrator, open **Backup**, enter your current password and a backup passphrase of 12–128 characters, repeat the passphrase, and download the encrypted backup. The file is named `npc-backup-<hostname>-<yyyymmdd-hhmm>.npcbak`, with the time in UTC. The whole file can be at most 64 MiB.

Backups are encrypted with scrypt and AES-256-GCM. They contain private keys and the master key that decrypts the other credentials. Keep the file in a separate, protected location and store the passphrase somewhere else; you need the original passphrase to restore. Backups are downloaded manually. There is no automatic schedule and no remote storage.

## What a backup contains

The paths below are relative to the data directory `/data` in the container:

| Included | Description |
|---|---|
| `npc.sqlite` | A consistent snapshot of the database, with users, hosts, settings, certificate metadata, notification channels and encrypted credentials. The history stored in the database is kept as well. |
| `keys/master.key` | The master key that decrypts the credentials in the database. |
| `certs/**` | Certificate chains, private keys, client CAs and the initial certificate. |
| `acme/**` (without `acme/webroot/**`) | ACME account and issued data. |
| `trusted-proxies/**`, `geoip/*.mmdb` | Trusted proxy cache and geolocation databases. |
| `crowdsec/online_api_credentials.yaml` | Included when it exists; `console.yaml` is not included. |
| CrowdSec allowlists | Exported with cscli into the backup manifest, including entries and expiry times. |

Not included: the generated nginx configuration, access logs, CrowdSec hub items, existing snapshots and backups, ACME challenge files, the LAPI database, the machine credentials file and the blocklist. After a restore, the local CrowdSec credentials and the nginx configuration are created again. Allowlist entries that are missing and have not expired are added; expired entries are not brought back.

## Restore on a new instance

1. Start Menshen with an empty data directory, open `http://<server>:81`, enter an email address, a name and a password of 10–128 characters, and create the first account as a **temporary administrator**.
2. Open **Backup**, select the `.npcbak` file, and enter the backup passphrase and the current password of the temporary administrator. When you restore onto an existing instance, use the password of its current administrator instead.
3. Confirm that settings, users and private keys will be replaced. Menshen verifies the file, stages it, restarts, and applies it before it opens the database and runs migrations.
4. Wait until the page returns to the sign-in page, then sign in with **the account and password from the backup**. The temporary administrator is replaced. If the restored admin domain is different, open the restored address. Passkeys still work only with the host name they were registered on.
5. Check the proxy hosts, certificates, notification channels and allowlists. Confirm the apply status and that your websites respond.

Until the first administrator is created, anyone who can reach port 81 can create an account. Complete the setup right after `docker compose up -d`, or restrict access to port 81 with a firewall until it is done.

Whether a backup can be restored depends on its list of database migrations: an older backup can be applied to a newer version that contains the same migrations at the start of its list. Backups from a newer version or a different branch are rejected. The version number alone does not guarantee compatibility.

## Previous data and failed restores

Before the backup is applied, the existing files that it replaces are moved to `data/backups/pre-restore-*` on the host (`/data/backups/pre-restore-*` in the container). These include the old SQLite database with its WAL, SHM and journal files, the master key, certificates, related caches and machine credentials. This is not a second backup of the whole data directory: local data that is not part of the restore is not necessarily moved. The retained directory is not encrypted with the `.npcbak` passphrase, so protect it like the original data. It also does not appear in the browser's downloads.

A wrong passphrase, a damaged file and an incompatible backup all give the same original error, `Backup file is invalid or the passphrase is wrong`. First check that you selected the right file and passphrase, and that the file is complete and not larger than 64 MiB. Do not delete existing data because of this message.

If applying the backup fails during startup, Menshen tries to put the previous files back and keeps the failed staging data in `data/backups/failed-restore-*`. Incomplete staging data is discarded with a warning. If the restore journal cannot be read, or putting the files back fails, Menshen aborts the startup and keeps the recovery files; a maintainer must then check the container log and the data directory. This mechanism handles interrupted processes. It does not guarantee that the file system survives a power failure, and there is no one-click way to return to `pre-restore-*`.
