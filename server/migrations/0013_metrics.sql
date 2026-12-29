-- IDs include their host kind; 0 is the default/admin server. History survives host deletion.
CREATE TABLE metrics_minute (
    host_id TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    requests INTEGER NOT NULL, s1xx INTEGER NOT NULL, s2xx INTEGER NOT NULL,
    s3xx INTEGER NOT NULL, s4xx INTEGER NOT NULL, s5xx INTEGER NOT NULL,
    stopped INTEGER NOT NULL, bytes INTEGER NOT NULL,
    b0 INTEGER NOT NULL, b1 INTEGER NOT NULL, b2 INTEGER NOT NULL, b3 INTEGER NOT NULL,
    b4 INTEGER NOT NULL, b5 INTEGER NOT NULL, b6 INTEGER NOT NULL, b7 INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    PRIMARY KEY (host_id, bucket)
);
CREATE INDEX metrics_minute_bucket_host ON metrics_minute(bucket, host_id);
CREATE TABLE metrics_hour (
    host_id TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    requests INTEGER NOT NULL, s1xx INTEGER NOT NULL, s2xx INTEGER NOT NULL,
    s3xx INTEGER NOT NULL, s4xx INTEGER NOT NULL, s5xx INTEGER NOT NULL,
    stopped INTEGER NOT NULL, bytes INTEGER NOT NULL,
    b0 INTEGER NOT NULL, b1 INTEGER NOT NULL, b2 INTEGER NOT NULL, b3 INTEGER NOT NULL,
    b4 INTEGER NOT NULL, b5 INTEGER NOT NULL, b6 INTEGER NOT NULL, b7 INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    PRIMARY KEY (host_id, bucket)
);
CREATE INDEX metrics_hour_bucket_host ON metrics_hour(bucket, host_id);
