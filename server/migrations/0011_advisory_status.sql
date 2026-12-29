CREATE TABLE advisories_status (
    id TEXT PRIMARY KEY,
    component TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
    cvss REAL CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
    summary TEXT NOT NULL DEFAULT '',
    url TEXT,
    affected TEXT NOT NULL DEFAULT '',
    fixed_version TEXT,
    published_at TEXT,
    seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','fixed_in_image','ignored','not_affected')),
    ignored_until TEXT,
    note TEXT NOT NULL DEFAULT ''
);
INSERT INTO advisories_status (id, component, source, severity, cvss, summary, url, affected,
    fixed_version, published_at, seen_at, status, ignored_until, note)
SELECT id, component, source, severity, cvss, summary, url, affected,
    fixed_version, published_at, seen_at, status, ignored_until, note FROM advisories;
DROP TABLE advisories;
ALTER TABLE advisories_status RENAME TO advisories;
CREATE INDEX advisories_component_status ON advisories(component, status);
CREATE INDEX advisories_severity ON advisories(severity, status);
