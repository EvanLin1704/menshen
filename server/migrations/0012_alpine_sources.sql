CREATE TABLE intel_sources_alpine (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('github_releases','github_tags','nginx_advisories','openssl_secjson','osv','nvd','crowdsec_hub','dbip','cloudflare','manifest','alpine_apkindex')),
    url TEXT NOT NULL,
    etag TEXT,
    last_modified TEXT,
    last_checked_at TEXT,
    next_check_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'never' CHECK (last_status IN ('never','ok','not_modified','failed')),
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0)
);
INSERT INTO intel_sources_alpine (name, kind, url, etag, last_modified, last_checked_at,
    next_check_at, last_status, last_error, consecutive_failures)
SELECT name, kind, url, etag, last_modified, last_checked_at,
    next_check_at, last_status, last_error, consecutive_failures FROM intel_sources;
DROP TABLE intel_sources;
ALTER TABLE intel_sources_alpine RENAME TO intel_sources;

DELETE FROM intel_sources WHERE name IN ('github.musl','github.libgcc','github.libstdcxx','github.ca-certificates','github.tzdata');
DELETE FROM settings WHERE key IN ('intel.source.github.musl','intel.source.github.libgcc','intel.source.github.libstdcxx','intel.source.github.ca-certificates','intel.source.github.tzdata');
-- Releases have no source column. Restrict cleanup to each retired fixed repo
-- and its components, preserving releases obtained from other sources.
DELETE FROM releases WHERE
    (component IN ('musl','musl-arm64') AND url LIKE 'https://github.com/ifduyue/musl/%') OR
    (component IN ('libgcc','libgcc-arm64','libstdcxx','libstdcxx-arm64') AND url LIKE 'https://github.com/gcc-mirror/gcc/%') OR
    (component IN ('ca-certificates','ca-certificates-arm64') AND url LIKE 'https://github.com/alpinelinux/ca-certificates/%') OR
    (component IN ('tzdata','tzdata-arm64') AND url LIKE 'https://github.com/eggert/tz/%');
