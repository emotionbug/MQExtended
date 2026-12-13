-- Stop all version 1 writers before applying this migration.
-- MySQL has no ADD COLUMN IF NOT EXISTS. Check each column independently
-- because an interrupted ALTER may already have committed.
SET @mqx_lock = CONCAT('mqx:',LEFT(SHA2(DATABASE(),256),60));
SET @mqx_locked = GET_LOCK(@mqx_lock,60);
SET @mqx_guard = IF(@mqx_locked=1, 'DO 0', 'SIGNAL SQLSTATE ''45000'' SET MESSAGE_TEXT=''migration lock unavailable''');
PREPARE mqx_statement FROM @mqx_guard;
EXECUTE mqx_statement;
DEALLOCATE PREPARE mqx_statement;
CREATE TABLE IF NOT EXISTS mqextended_journal_lanes (
    lane BIGINT PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
    pos BIGINT NOT NULL DEFAULT 0, written BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB;
SET @mqx_alter = IF(EXISTS(SELECT 1 FROM information_schema.columns
    WHERE table_schema=DATABASE() AND table_name='mqextended_head' AND column_name='written'),
    'DO 0', 'ALTER TABLE mqextended_head ADD COLUMN written BIGINT NOT NULL DEFAULT 0');
PREPARE mqx_statement FROM @mqx_alter;
EXECUTE mqx_statement;
DEALLOCATE PREPARE mqx_statement;
SET @mqx_alter = IF(EXISTS(SELECT 1 FROM information_schema.columns
    WHERE table_schema=DATABASE() AND table_name='mqextended_mqtt_state' AND column_name='applied_count'),
    'DO 0', 'ALTER TABLE mqextended_mqtt_state ADD COLUMN applied_count BIGINT NOT NULL DEFAULT 0');
PREPARE mqx_statement FROM @mqx_alter;
EXECUTE mqx_statement;
DEALLOCATE PREPARE mqx_statement;
START TRANSACTION;
UPDATE mqextended_head SET written=pos WHERE written=0 AND pos>0;
UPDATE mqextended_mqtt_state SET applied_count=applied WHERE applied_count=0 AND applied>0;
INSERT INTO mqextended_schema_migrations (version) VALUES (2) ON DUPLICATE KEY UPDATE version=2;
COMMIT;
DO RELEASE_LOCK(@mqx_lock);
