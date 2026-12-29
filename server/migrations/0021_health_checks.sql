ALTER TABLE proxy_hosts ADD COLUMN health_check INTEGER NOT NULL DEFAULT 0 CHECK (health_check IN (0,1));
ALTER TABLE proxy_hosts ADD COLUMN health_check_path TEXT NOT NULL DEFAULT '/';
ALTER TABLE streams ADD COLUMN health_check INTEGER NOT NULL DEFAULT 0 CHECK (health_check IN (0,1));
CREATE TABLE host_health (
    kind TEXT NOT NULL CHECK (kind IN ('proxy','stream')),
    host_id INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('up','down')),
    since TEXT NOT NULL,
    PRIMARY KEY (kind, host_id)
);
