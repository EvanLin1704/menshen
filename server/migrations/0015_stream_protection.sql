ALTER TABLE streams ADD COLUMN allowed_sources TEXT NOT NULL DEFAULT '[]';
ALTER TABLE streams ADD COLUMN crowdsec_bans INTEGER NOT NULL DEFAULT 1 CHECK (crowdsec_bans IN (0,1));
ALTER TABLE streams ADD COLUMN geo_mode TEXT NOT NULL DEFAULT 'off' CHECK (geo_mode IN ('off','allow','deny'));
ALTER TABLE streams ADD COLUMN geo_countries TEXT NOT NULL DEFAULT '[]';
