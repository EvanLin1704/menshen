CREATE TABLE notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('telegram','email')),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    config TEXT NOT NULL CHECK (json_valid(config)),
    secret_enc TEXT,
    threshold TEXT NOT NULL DEFAULT 'high' CHECK (threshold IN ('critical','high','medium','low')),
    digest_hour INTEGER NOT NULL DEFAULT 8 CHECK (digest_hour BETWEEN 0 AND 23),
    quiet_from INTEGER CHECK (quiet_from IS NULL OR (quiet_from BETWEEN 0 AND 1439)),
    quiet_to INTEGER CHECK (quiet_to IS NULL OR (quiet_to BETWEEN 0 AND 1439)),
    routing TEXT NOT NULL CHECK (json_valid(routing)),
    last_test_at TEXT,
    last_test_ok INTEGER CHECK (last_test_ok IS NULL OR last_test_ok IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK ((quiet_from IS NULL) = (quiet_to IS NULL))
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
    key TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(data)),
    occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    delivery TEXT NOT NULL DEFAULT 'immediate' CHECK (delivery IN ('immediate','digest','off')),
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE (key)
);
CREATE INDEX events_created ON events(created_at);
CREATE INDEX events_type_severity ON events(type, severity);
CREATE TABLE digests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    event_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(event_ids)),
    created_at TEXT NOT NULL
);
CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
    digest_id INTEGER REFERENCES digests(id) ON DELETE SET NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TEXT,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','failed')),
    last_error TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX outbox_status_next ON outbox(status, next_attempt_at);
CREATE INDEX outbox_channel ON outbox(channel_id, created_at);
INSERT INTO settings(key, value, updated_at) VALUES
    ('notifications.default_threshold', '"high"', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('notifications.waf_digest', 'true', strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ('notifications.login_anomalies', 'true', strftime('%Y-%m-%dT%H:%M:%fZ','now'));
