CREATE TABLE mcp_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id INTEGER NOT NULL,
    token_name TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    operations TEXT NOT NULL CHECK (json_valid(operations)),
    changes TEXT NOT NULL CHECK (json_valid(changes)),
    status TEXT NOT NULL CHECK (status IN ('pending','applying','applied','failed','rejected','cancelled','expired','outdated')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by_id INTEGER,
    decided_by TEXT,
    finished_at TEXT,
    committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0,1)),
    created_hosts TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(created_hosts)),
    failure TEXT CHECK (failure IS NULL OR json_valid(failure))
);
CREATE INDEX mcp_proposals_status ON mcp_proposals(status, id);
