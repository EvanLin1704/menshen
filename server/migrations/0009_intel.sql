CREATE TABLE intel_sources (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('github_releases','github_tags','nginx_advisories','openssl_secjson','osv','nvd','crowdsec_hub','dbip','cloudflare','manifest')),
    url TEXT NOT NULL,
    etag TEXT,
    last_modified TEXT,
    last_checked_at TEXT,
    next_check_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'never' CHECK (last_status IN ('never','ok','not_modified','failed')),
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0)
);
CREATE TABLE releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    component TEXT NOT NULL,
    version TEXT NOT NULL,
    published_at TEXT,
    url TEXT,
    is_newer INTEGER NOT NULL DEFAULT 0 CHECK (is_newer IN (0,1)),
    seen_at TEXT NOT NULL,
    notified_at TEXT,
    UNIQUE (component, version)
);
CREATE INDEX releases_component_seen ON releases(component, seen_at);
CREATE TABLE advisories (
    id TEXT PRIMARY KEY,
    component TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
    cvss REAL CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
    summary TEXT NOT NULL DEFAULT '',
    url TEXT,
    affected TEXT NOT NULL DEFAULT '',
    fixed_version TEXT,
    published_at TEXT,
    seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','fixed_in_image','ignored')),
    ignored_until TEXT,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX advisories_component_status ON advisories(component, status);
CREATE INDEX advisories_severity ON advisories(severity, status);
INSERT INTO settings(key, value, updated_at) VALUES
    ('updates.check_every_hours', '6', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('updates.github_token_enc', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('updates.nvd_api_key_enc', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('updates.manifest_url', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('updates.auto_apply', '{"hubRules":true,"geoip":true,"cloudflare":true}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('updates.hub_hour', '4', strftime('%Y-%m-%dT%H:%M:%fZ','now'));
