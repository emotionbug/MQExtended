-- MQExtended SQL schema 1. Run the whole file in a dedicated session.
BEGIN;
-- Only startup uses the advisory lock. Normal writes serialize on the head row.
SELECT pg_advisory_xact_lock(5571323233524630868);
CREATE SCHEMA IF NOT EXISTS mqextended;
CREATE TABLE IF NOT EXISTS mqextended.head (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL,
    settings bytea NOT NULL,
    pos bigint NOT NULL DEFAULT 0,
    snapshot_pos bigint NOT NULL DEFAULT 0,
    snapshot bytea,
    CHECK (snapshot_pos BETWEEN 0 AND pos),
    CHECK ((snapshot_pos = 0) = (snapshot IS NULL))
);
CREATE TABLE IF NOT EXISTS mqextended.journal (
    pos bigint PRIMARY KEY,
    data bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS mqextended.nodes (
    id bigint PRIMARY KEY CHECK (id > 0),
    token bytea NOT NULL,
    expires timestamptz NOT NULL,
    applied bigint NOT NULL,
    sample bytea
);
CREATE TABLE IF NOT EXISTS mqextended.schema_migrations (
    version bigint PRIMARY KEY CHECK (version > 0),
    applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO mqextended.schema_migrations (version) VALUES (1) ON CONFLICT DO NOTHING;
COMMIT;
