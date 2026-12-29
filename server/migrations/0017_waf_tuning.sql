ALTER TABLE proxy_hosts ADD COLUMN waf_paranoia_level INTEGER NULL CHECK (waf_paranoia_level BETWEEN 1 AND 4);
ALTER TABLE proxy_hosts ADD COLUMN waf_disabled_categories TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(waf_disabled_categories) AND json_type(waf_disabled_categories) = 'array');
ALTER TABLE proxy_hosts ADD COLUMN waf_anomaly_threshold INTEGER NULL CHECK (waf_anomaly_threshold BETWEEN 3 AND 100);

-- Target exclusions store a canonical {ruleId,target} JSON value; legacy values are unchanged.
CREATE TABLE waf_exclusions_w3 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('rule_id','rule_name','path','target')),
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
INSERT INTO waf_exclusions_w3 SELECT * FROM waf_exclusions;
-- Preserve the AUTOINCREMENT high-water mark, including previously deleted ids.
UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'waf_exclusions'), 0)) WHERE name = 'waf_exclusions_w3';
DROP TABLE waf_exclusions;
ALTER TABLE waf_exclusions_w3 RENAME TO waf_exclusions;
