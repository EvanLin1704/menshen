ALTER TABLE proxy_hosts ADD COLUMN waf_mode TEXT NOT NULL DEFAULT 'off' CHECK (waf_mode IN ('off','detect','block'));
ALTER TABLE proxy_hosts ADD COLUMN header_preset TEXT NOT NULL DEFAULT 'basic' CHECK (header_preset IN ('basic','strict','custom'));
ALTER TABLE proxy_hosts ADD COLUMN custom_csp TEXT NOT NULL DEFAULT '';
ALTER TABLE proxy_hosts ADD COLUMN hsts_preload INTEGER NOT NULL DEFAULT 0 CHECK (hsts_preload IN (0,1));
ALTER TABLE proxy_hosts ADD COLUMN geo_mode TEXT NOT NULL DEFAULT 'off' CHECK (geo_mode IN ('off','allow','deny'));
ALTER TABLE proxy_hosts ADD COLUMN geo_countries TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(geo_countries));
ALTER TABLE proxy_hosts ADD COLUMN waf_remediation TEXT NOT NULL DEFAULT 'ban' CHECK (waf_remediation IN ('ban','captcha'));
ALTER TABLE proxy_hosts ADD COLUMN waf_body_inspection INTEGER NOT NULL DEFAULT 1 CHECK (waf_body_inspection IN (0,1));
ALTER TABLE proxy_hosts ADD COLUMN rate_limit_preset TEXT NOT NULL DEFAULT 'off' CHECK (rate_limit_preset IN ('off','relaxed','standard','strict'));
ALTER TABLE proxy_hosts ADD COLUMN forward_auth_url TEXT;
ALTER TABLE proxy_hosts ADD COLUMN client_ca_certificate_id INTEGER;
ALTER TABLE proxy_hosts ADD COLUMN proxy_protocol_out INTEGER NOT NULL DEFAULT 0 CHECK (proxy_protocol_out IN (0,1));
ALTER TABLE redirection_hosts ADD COLUMN waf_mode TEXT NOT NULL DEFAULT 'off' CHECK (waf_mode IN ('off','detect','block'));
ALTER TABLE redirection_hosts ADD COLUMN header_preset TEXT NOT NULL DEFAULT 'basic' CHECK (header_preset IN ('basic','strict','custom'));
ALTER TABLE redirection_hosts ADD COLUMN custom_csp TEXT NOT NULL DEFAULT '';
ALTER TABLE redirection_hosts ADD COLUMN hsts_preload INTEGER NOT NULL DEFAULT 0 CHECK (hsts_preload IN (0,1));
ALTER TABLE redirection_hosts ADD COLUMN geo_mode TEXT NOT NULL DEFAULT 'off' CHECK (geo_mode IN ('off','allow','deny'));
ALTER TABLE redirection_hosts ADD COLUMN geo_countries TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(geo_countries));
ALTER TABLE dead_hosts ADD COLUMN waf_mode TEXT NOT NULL DEFAULT 'off' CHECK (waf_mode IN ('off','detect','block'));
ALTER TABLE dead_hosts ADD COLUMN header_preset TEXT NOT NULL DEFAULT 'basic' CHECK (header_preset IN ('basic','strict','custom'));
ALTER TABLE dead_hosts ADD COLUMN custom_csp TEXT NOT NULL DEFAULT '';
ALTER TABLE dead_hosts ADD COLUMN hsts_preload INTEGER NOT NULL DEFAULT 0 CHECK (hsts_preload IN (0,1));
ALTER TABLE dead_hosts ADD COLUMN geo_mode TEXT NOT NULL DEFAULT 'off' CHECK (geo_mode IN ('off','allow','deny'));
ALTER TABLE dead_hosts ADD COLUMN geo_countries TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(geo_countries));
ALTER TABLE certificates ADD COLUMN kind TEXT NOT NULL DEFAULT 'server' CHECK (kind IN ('server','client_ca'));
CREATE TABLE waf_exclusions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('rule_id','rule_name','path')),
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
INSERT INTO settings(key, value, updated_at) VALUES
    ('security.paranoia_level', '1', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.appsec_failure_action', '"passthrough"', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.appsec_body_limit_bytes', '1048576', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.captcha', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.captcha_secret_enc', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.community_blocklist', 'false', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.console_enrol_key_enc', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.proxy_protocol_in', 'false', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.trusted_proxies', '{"manual":[],"cloudflare":false,"cloudflareUpdatedAt":null}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.privacy_logging', 'false', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.admin_host', '{"enabled":false,"domainName":null,"certificateId":null,"allowCidrs":[],"clientCaCertificateId":null,"http3":false}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.geoip', '{"enabled":false,"source":"dbip-lite","edition":null,"updatedAt":null}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.hub', '{"snapshot":null,"lastUpdateAt":null,"lastUpgradeAt":null}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('security.passkey_login', 'true', strftime('%Y-%m-%dT%H:%M:%fZ','now'));
