CREATE TABLE passkeys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    counter INTEGER NOT NULL CHECK (counter >= 0 AND counter <= 4294967295),
    transports TEXT NOT NULL CHECK (json_valid(transports) AND json_type(transports) = 'array'),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX passkeys_user_id_idx ON passkeys(user_id);
