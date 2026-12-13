-- Stop all version 1 writers before applying this migration.
BEGIN;
SELECT pg_advisory_xact_lock(5571323233524630868);
CREATE TABLE IF NOT EXISTS mqextended.journal_lanes (
    lane bigint PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
    pos bigint NOT NULL DEFAULT 0 CHECK (pos >= 0),
    written bigint NOT NULL DEFAULT 0 CHECK (written >= 0)
);
ALTER TABLE mqextended.head ADD COLUMN IF NOT EXISTS written bigint NOT NULL DEFAULT 0;
ALTER TABLE mqextended.mqtt_state ADD COLUMN IF NOT EXISTS applied_count bigint NOT NULL DEFAULT 0;
-- Before parallel writes each position accounted for exactly one command.
UPDATE mqextended.head SET written=pos WHERE written=0 AND pos>0;
UPDATE mqextended.mqtt_state SET applied_count=applied WHERE applied_count=0 AND applied>0;
INSERT INTO mqextended.schema_migrations (version) VALUES (2) ON CONFLICT DO NOTHING;
COMMIT;
