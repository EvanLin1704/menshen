CREATE TABLE import_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  source_path TEXT NOT NULL,
  summary TEXT NOT NULL CHECK (json_valid(summary)),
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed'))
);
