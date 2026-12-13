-- MQExtended SQL schema 1 for MySQL and MariaDB. Stop on the first error.
CREATE TABLE IF NOT EXISTS mqextended_head (
    singleton TINYINT PRIMARY KEY, version BIGINT NOT NULL, settings LONGBLOB NOT NULL,
    pos BIGINT NOT NULL DEFAULT 0 CHECK (pos >= 0),
    written BIGINT NOT NULL DEFAULT 0 CHECK (written >= 0),
    CHECK (singleton=1)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_journal_lanes (
    lane BIGINT PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
    pos BIGINT NOT NULL DEFAULT 0 CHECK (pos >= 0),
    written BIGINT NOT NULL DEFAULT 0 CHECK (written >= 0)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_journal (
    pos BIGINT PRIMARY KEY, data LONGBLOB NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_nodes (
    id BIGINT PRIMARY KEY, token BINARY(16) NOT NULL, applied BIGINT NOT NULL,
    expires DATETIME(6) NOT NULL, node_sample LONGBLOB
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_mqtt_state (
    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),
    applied BIGINT NOT NULL CHECK (applied >= 0),
    applied_count BIGINT NOT NULL DEFAULT 0 CHECK (applied_count >= 0),
    runtime_data LONGBLOB,
    security_data LONGBLOB,
    telemetry_data LONGBLOB,
    iot_data LONGBLOB
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_sessions (
    client_key BINARY(32) PRIMARY KEY,
    client_id MEDIUMTEXT CHARACTER SET utf8mb4 NOT NULL,
    epoch BIGINT NOT NULL,
    owner_node BIGINT NOT NULL,
    persistent BIGINT NOT NULL CHECK (persistent IN (0, 1)),
    expires_at BIGINT NOT NULL,
    delivery_count BIGINT NOT NULL,
    attributes LONGBLOB NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_subscriptions (
    client_key BINARY(32) NOT NULL,
    topic_filter MEDIUMTEXT CHARACTER SET utf8mb4 NOT NULL,
    sub_order BIGINT NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    bridge BIGINT NOT NULL,
    no_local BIGINT NOT NULL,
    retain_as_published BIGINT NOT NULL,
    identifier BIGINT NOT NULL,
    rotation_order BIGINT NOT NULL CHECK (rotation_order >= 0),
    PRIMARY KEY (client_key, sub_order),
    FOREIGN KEY (client_key) REFERENCES mqextended_sessions(client_key) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_messages (
    message_key BINARY(32) PRIMARY KEY,
    topic MEDIUMTEXT CHARACTER SET utf8mb4 NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    retain_flag BIGINT NOT NULL,
    payload LONGBLOB NOT NULL,
    attributes LONGBLOB NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_retained_messages (
    topic_key BINARY(32) PRIMARY KEY,
    topic MEDIUMTEXT CHARACTER SET utf8mb4 NOT NULL,
    message_key BINARY(32) NOT NULL,
    path_order LONGBLOB NOT NULL,
    FOREIGN KEY (message_key) REFERENCES mqextended_messages(message_key)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_deliveries (
    client_key BINARY(32) NOT NULL,
    seq_no BIGINT NOT NULL,
    queue_kind VARCHAR(20) NOT NULL,
    packet_id BIGINT NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    phase VARCHAR(20) NOT NULL,
    duplicate_flag BIGINT NOT NULL,
    message_key BINARY(32),
    attributes LONGBLOB NOT NULL,
    PRIMARY KEY (client_key, seq_no),
    FOREIGN KEY (client_key) REFERENCES mqextended_sessions(client_key) ON DELETE CASCADE,
    FOREIGN KEY (message_key) REFERENCES mqextended_messages(message_key)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mqextended_schema_migrations (
    version BIGINT PRIMARY KEY CHECK (version > 0),
    applied_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;
INSERT INTO mqextended_mqtt_state (singleton, applied) VALUES (1, 0) ON DUPLICATE KEY UPDATE singleton=1;
INSERT INTO mqextended_schema_migrations (version) VALUES (1)
    ON DUPLICATE KEY UPDATE version = 1;
COMMIT;
