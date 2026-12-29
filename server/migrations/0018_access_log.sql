INSERT INTO settings (key, value, updated_at) VALUES
  ('logs.enabled', 'true', strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  ('logs.retention_days', '7', strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  ('logs.max_total_mib', '1024', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
