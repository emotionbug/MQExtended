-- MQExtended SQL schema 2. Stop older brokers before applying this migration.
CREATE TABLE IF NOT EXISTS mqextended_mqtt_state (
    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),
    applied BIGINT NOT NULL CHECK (applied >= 0),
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
INSERT INTO mqextended_mqtt_state (singleton, applied) VALUES (1, 0) ON DUPLICATE KEY UPDATE singleton=1;
INSERT INTO mqextended_schema_migrations (version) VALUES (2) ON DUPLICATE KEY UPDATE version=2;
COMMIT;
