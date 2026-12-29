CREATE TABLE access_lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    satisfy_any INTEGER NOT NULL DEFAULT 0 CHECK (satisfy_any IN (0,1)),
    pass_auth INTEGER NOT NULL DEFAULT 0 CHECK (pass_auth IN (0,1)),
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE access_list_auth (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    UNIQUE (access_list_id, username)
);
CREATE TABLE access_list_clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    directive TEXT NOT NULL CHECK (directive IN ('allow','deny'))
);
CREATE INDEX access_list_clients_order ON access_list_clients(access_list_id, id);
CREATE TABLE proxy_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_names TEXT NOT NULL CHECK (json_valid(domain_names)),
    forward_scheme TEXT NOT NULL CHECK (forward_scheme IN ('http','https')),
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL CHECK (forward_port BETWEEN 1 AND 65535),
    certificate_id INTEGER,
    ssl_forced INTEGER NOT NULL DEFAULT 0 CHECK (ssl_forced IN (0,1)),
    http3 INTEGER NOT NULL DEFAULT 0 CHECK (http3 IN (0,1)),
    hsts_enabled INTEGER NOT NULL DEFAULT 0 CHECK (hsts_enabled IN (0,1)),
    hsts_subdomains INTEGER NOT NULL DEFAULT 0 CHECK (hsts_subdomains IN (0,1)),
    allow_websocket_upgrade INTEGER NOT NULL DEFAULT 0 CHECK (allow_websocket_upgrade IN (0,1)),
    block_exploits INTEGER NOT NULL DEFAULT 0 CHECK (block_exploits IN (0,1)),
    caching_enabled INTEGER NOT NULL DEFAULT 0 CHECK (caching_enabled IN (0,1)),
    access_list_id INTEGER REFERENCES access_lists(id),
    advanced_config TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE proxy_host_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position BETWEEN 0 AND 99),
    path TEXT NOT NULL,
    forward_scheme TEXT NOT NULL CHECK (forward_scheme IN ('http','https')),
    forward_host TEXT NOT NULL,
    forward_port INTEGER NOT NULL CHECK (forward_port BETWEEN 1 AND 65535),
    advanced_config TEXT NOT NULL DEFAULT '',
    UNIQUE (proxy_host_id, position),
    UNIQUE (proxy_host_id, path)
);
CREATE TABLE redirection_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_names TEXT NOT NULL CHECK (json_valid(domain_names)),
    forward_scheme TEXT NOT NULL CHECK (forward_scheme IN ('auto','http','https')),
    forward_domain_name TEXT NOT NULL,
    forward_http_code INTEGER NOT NULL CHECK (forward_http_code IN (300,301,302,303,307,308)),
    preserve_path INTEGER NOT NULL DEFAULT 1 CHECK (preserve_path IN (0,1)),
    certificate_id INTEGER,
    ssl_forced INTEGER NOT NULL DEFAULT 0 CHECK (ssl_forced IN (0,1)),
    http3 INTEGER NOT NULL DEFAULT 0 CHECK (http3 IN (0,1)),
    hsts_enabled INTEGER NOT NULL DEFAULT 0 CHECK (hsts_enabled IN (0,1)),
    hsts_subdomains INTEGER NOT NULL DEFAULT 0 CHECK (hsts_subdomains IN (0,1)),
    block_exploits INTEGER NOT NULL DEFAULT 0 CHECK (block_exploits IN (0,1)),
    advanced_config TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE dead_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_names TEXT NOT NULL CHECK (json_valid(domain_names)),
    certificate_id INTEGER,
    ssl_forced INTEGER NOT NULL DEFAULT 0 CHECK (ssl_forced IN (0,1)),
    http3 INTEGER NOT NULL DEFAULT 0 CHECK (http3 IN (0,1)),
    hsts_enabled INTEGER NOT NULL DEFAULT 0 CHECK (hsts_enabled IN (0,1)),
    hsts_subdomains INTEGER NOT NULL DEFAULT 0 CHECK (hsts_subdomains IN (0,1)),
    advanced_config TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE streams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incoming_port INTEGER NOT NULL CHECK (incoming_port BETWEEN 1 AND 65535),
    forwarding_host TEXT NOT NULL,
    forwarding_port INTEGER NOT NULL CHECK (forwarding_port BETWEEN 1 AND 65535),
    tcp_forwarding INTEGER NOT NULL CHECK (tcp_forwarding IN (0,1)),
    udp_forwarding INTEGER NOT NULL CHECK (udp_forwarding IN (0,1)),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (tcp_forwarding = 1 OR udp_forwarding = 1)
);
CREATE TABLE config_generations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    trigger TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user','api_token','system')),
    actor_id INTEGER,
    hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('applied','rolled_back','failed','superseded')),
    nginx_test_output TEXT,
    error TEXT
);
-- Private manifest, deliberately separate from the public Generation contract.
CREATE TABLE config_generation_files (
    generation_id INTEGER NOT NULL REFERENCES config_generations(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (generation_id, path)
);
CREATE INDEX config_generations_status ON config_generations(status, id);
CREATE INDEX proxy_hosts_enabled ON proxy_hosts(enabled, id);
CREATE INDEX proxy_hosts_owner ON proxy_hosts(owner_user_id, id);
CREATE INDEX redirection_hosts_enabled ON redirection_hosts(enabled, id);
CREATE INDEX redirection_hosts_owner ON redirection_hosts(owner_user_id, id);
CREATE INDEX dead_hosts_enabled ON dead_hosts(enabled, id);
CREATE INDEX dead_hosts_owner ON dead_hosts(owner_user_id, id);
CREATE INDEX streams_enabled ON streams(enabled, id);
CREATE INDEX streams_owner ON streams(owner_user_id, id);
INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES
    ('nginx.default_site', '{"mode":"close_444"}', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('nginx.public_https_port', '443', strftime('%Y-%m-%dT%H:%M:%fZ','now'));
