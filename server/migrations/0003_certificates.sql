CREATE TABLE dns_credentials (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('cloudflare')),
    secret_enc TEXT NOT NULL,
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE certificates (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('acme','custom')),
    challenge TEXT CHECK (challenge IN ('http-01','dns-01')),
    dns_credential_id INTEGER REFERENCES dns_credentials(id),
    domain_names TEXT NOT NULL CHECK (json_valid(domain_names)),
    key_type TEXT NOT NULL CHECK (key_type IN ('ec256','ec384','rsa2048','rsa4096')),
    status TEXT NOT NULL CHECK (status IN ('pending','issued','failed','expired','revoked')),
    not_before TEXT,
    not_after TEXT,
    issuer TEXT,
    serial TEXT,
    fingerprint_sha256 TEXT,
    last_error TEXT,
    last_attempt_at TEXT,
    next_renewal_check_at TEXT,
    renewed_at TEXT,
    owner_user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX certificates_status ON certificates(status);
CREATE INDEX certificates_next_renewal_check_at ON certificates(next_renewal_check_at);
INSERT INTO settings (key, value, updated_at) VALUES
    ('acme.email', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('acme.directory_url', '"https://acme-v02.api.letsencrypt.org/directory"', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('acme.ca_bundle_path', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('acme.profile', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('acme.key_type', '"ec256"', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('acme.tos_accepted_at', 'null', strftime('%Y-%m-%dT%H:%M:%fZ','now'));
