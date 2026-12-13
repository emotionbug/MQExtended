-- MQExtended SQL schema 1 for MySQL and MariaDB. Stop on the first error.
CREATE TABLE IF NOT EXISTS mqextended_head (
    singleton TINYINT PRIMARY KEY, version BIGINT NOT NULL, settings LONGBLOB NOT NULL,
    pos BIGINT NOT NULL DEFAULT 0, snapshot_pos BIGINT NOT NULL DEFAULT 0, snapshot LONGBLOB,
    CHECK (singleton=1), CHECK (snapshot_pos BETWEEN 0 AND pos)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_journal (
    pos BIGINT PRIMARY KEY, data LONGBLOB NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_nodes (
    id BIGINT PRIMARY KEY, token BINARY(16) NOT NULL, applied BIGINT NOT NULL,
    expires DATETIME(6) NOT NULL, node_sample LONGBLOB
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_schema_migrations (
    version BIGINT PRIMARY KEY CHECK (version > 0),
    applied_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;
INSERT INTO mqextended_schema_migrations (version) VALUES (1)
    ON DUPLICATE KEY UPDATE version = 1;
COMMIT;
