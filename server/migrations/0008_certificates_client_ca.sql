-- The migration runner wraps this rebuild and its inventory entry in one transaction.
-- 0003/0006 define two indexes, one outbound foreign key and no certificate triggers.
CREATE TABLE certificates_client_ca (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('acme','custom')),
    challenge TEXT CHECK (challenge IN ('http-01','dns-01')),
    dns_credential_id INTEGER REFERENCES dns_credentials(id),
    domain_names TEXT NOT NULL CHECK (json_valid(domain_names)),
    key_type TEXT CHECK (key_type IS NULL OR key_type IN ('ec256','ec384','rsa2048','rsa4096')),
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
    updated_at TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'server' CHECK (kind IN ('server','client_ca'))
);
INSERT INTO certificates_client_ca (
    id, name, provider, challenge, dns_credential_id, domain_names, key_type, status,
    not_before, not_after, issuer, serial, fingerprint_sha256, last_error,
    last_attempt_at, next_renewal_check_at, renewed_at, owner_user_id, created_at, updated_at, kind
) SELECT
    id, name, provider, challenge, dns_credential_id, domain_names, key_type, status,
    not_before, not_after, issuer, serial, fingerprint_sha256, last_error,
    last_attempt_at, next_renewal_check_at, renewed_at, owner_user_id, created_at, updated_at, kind
FROM certificates;
DROP TABLE certificates;
ALTER TABLE certificates_client_ca RENAME TO certificates;
CREATE INDEX certificates_status ON certificates(status);
CREATE INDEX certificates_next_renewal_check_at ON certificates(next_renewal_check_at);
