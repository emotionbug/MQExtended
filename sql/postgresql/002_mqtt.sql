-- MQExtended SQL schema 2. Stop older brokers before applying this migration.
BEGIN;
SELECT pg_advisory_xact_lock(5571323233524630868);
CREATE TABLE IF NOT EXISTS mqextended.mqtt_state (
    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),
    applied BIGINT NOT NULL CHECK (applied >= 0),
    runtime_data BYTEA,
    security_data BYTEA,
    telemetry_data BYTEA,
    iot_data BYTEA
);
CREATE TABLE IF NOT EXISTS mqextended.sessions (
    client_key BYTEA PRIMARY KEY,
    client_id TEXT NOT NULL,
    epoch BIGINT NOT NULL,
    owner_node BIGINT NOT NULL,
    persistent BIGINT NOT NULL CHECK (persistent IN (0, 1)),
    expires_at BIGINT NOT NULL,
    delivery_count BIGINT NOT NULL,
    attributes BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS mqextended.subscriptions (
    client_key BYTEA NOT NULL,
    topic_filter TEXT NOT NULL,
    sub_order BIGINT NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    bridge BIGINT NOT NULL,
    no_local BIGINT NOT NULL,
    retain_as_published BIGINT NOT NULL,
    identifier BIGINT NOT NULL,
    PRIMARY KEY (client_key, sub_order),
    FOREIGN KEY (client_key) REFERENCES mqextended.sessions(client_key) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mqextended.messages (
    message_key BYTEA PRIMARY KEY,
    topic TEXT NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    retain_flag BIGINT NOT NULL,
    payload BYTEA NOT NULL,
    attributes BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS mqextended.retained_messages (
    topic_key BYTEA PRIMARY KEY,
    topic TEXT NOT NULL,
    message_key BYTEA NOT NULL,
    path_order BYTEA NOT NULL,
    FOREIGN KEY (message_key) REFERENCES mqextended.messages(message_key)
);
CREATE INDEX IF NOT EXISTS mqx_retained_msg ON mqextended.retained_messages(message_key);
CREATE TABLE IF NOT EXISTS mqextended.deliveries (
    client_key BYTEA NOT NULL,
    seq_no BIGINT NOT NULL,
    queue_kind VARCHAR(20) NOT NULL,
    packet_id BIGINT NOT NULL,
    qos BIGINT NOT NULL CHECK (qos BETWEEN 0 AND 2),
    phase VARCHAR(20) NOT NULL,
    duplicate_flag BIGINT NOT NULL,
    message_key BYTEA,
    attributes BYTEA NOT NULL,
    PRIMARY KEY (client_key, seq_no),
    FOREIGN KEY (client_key) REFERENCES mqextended.sessions(client_key) ON DELETE CASCADE,
    FOREIGN KEY (message_key) REFERENCES mqextended.messages(message_key)
);
CREATE INDEX IF NOT EXISTS mqx_deliveries_msg ON mqextended.deliveries(message_key);
INSERT INTO mqextended.mqtt_state (singleton, applied) VALUES (1, 0) ON CONFLICT DO NOTHING;
INSERT INTO mqextended.schema_migrations (version) VALUES (2) ON CONFLICT DO NOTHING;
COMMIT;
