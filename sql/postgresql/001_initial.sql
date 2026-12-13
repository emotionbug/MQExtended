-- MQExtended SQL schema 1. Run the whole file in a dedicated session.
BEGIN;
-- Serialize concurrent schema installs, not journal writes.
SELECT pg_advisory_xact_lock(5571323233524630868);
CREATE SCHEMA IF NOT EXISTS mqextended;
CREATE TABLE IF NOT EXISTS mqextended.head (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL,
    settings bytea NOT NULL,
    pos bigint NOT NULL DEFAULT 0 CHECK (pos >= 0),
    written bigint NOT NULL DEFAULT 0 CHECK (written >= 0)
);
CREATE TABLE IF NOT EXISTS mqextended.journal_lanes (
    lane bigint PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
    pos bigint NOT NULL DEFAULT 0 CHECK (pos >= 0),
    written bigint NOT NULL DEFAULT 0 CHECK (written >= 0)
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
CREATE TABLE IF NOT EXISTS mqextended.mqtt_state (
    singleton bigint PRIMARY KEY CHECK (singleton = 1),
    applied bigint NOT NULL CHECK (applied >= 0),
    applied_count bigint NOT NULL DEFAULT 0 CHECK (applied_count >= 0),
    runtime_data bytea,
    security_data bytea,
    telemetry_data bytea,
    iot_data bytea
);
CREATE TABLE IF NOT EXISTS mqextended.sessions (
    client_key bytea PRIMARY KEY,
    client_id text NOT NULL,
    epoch bigint NOT NULL,
    owner_node bigint NOT NULL,
    persistent bigint NOT NULL CHECK (persistent IN (0, 1)),
    expires_at bigint NOT NULL,
    delivery_count bigint NOT NULL,
    attributes bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS mqextended.subscriptions (
    client_key bytea NOT NULL,
    topic_filter text NOT NULL,
    sub_order bigint NOT NULL,
    qos bigint NOT NULL CHECK (qos BETWEEN 0 AND 2),
    bridge bigint NOT NULL,
    no_local bigint NOT NULL,
    retain_as_published bigint NOT NULL,
    identifier bigint NOT NULL,
    rotation_order bigint NOT NULL CHECK (rotation_order >= 0),
    PRIMARY KEY (client_key, sub_order),
    FOREIGN KEY (client_key) REFERENCES mqextended.sessions(client_key) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mqextended.messages (
    message_key bytea PRIMARY KEY,
    topic text NOT NULL,
    qos bigint NOT NULL CHECK (qos BETWEEN 0 AND 2),
    retain_flag bigint NOT NULL,
    payload bytea NOT NULL,
    attributes bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS mqextended.retained_messages (
    topic_key bytea PRIMARY KEY,
    topic text NOT NULL,
    message_key bytea NOT NULL,
    path_order bytea NOT NULL,
    FOREIGN KEY (message_key) REFERENCES mqextended.messages(message_key)
);
CREATE INDEX IF NOT EXISTS mqx_retained_msg ON mqextended.retained_messages(message_key);
CREATE TABLE IF NOT EXISTS mqextended.deliveries (
    client_key bytea NOT NULL,
    seq_no bigint NOT NULL,
    queue_kind varchar(20) NOT NULL,
    packet_id bigint NOT NULL,
    qos bigint NOT NULL CHECK (qos BETWEEN 0 AND 2),
    phase varchar(20) NOT NULL,
    duplicate_flag bigint NOT NULL,
    message_key bytea,
    attributes bytea NOT NULL,
    PRIMARY KEY (client_key, seq_no),
    FOREIGN KEY (client_key) REFERENCES mqextended.sessions(client_key) ON DELETE CASCADE,
    FOREIGN KEY (message_key) REFERENCES mqextended.messages(message_key)
);
CREATE INDEX IF NOT EXISTS mqx_deliveries_msg ON mqextended.deliveries(message_key);
CREATE TABLE IF NOT EXISTS mqextended.schema_migrations (
    version bigint PRIMARY KEY CHECK (version > 0),
    applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO mqextended.mqtt_state (singleton, applied) VALUES (1, 0) ON CONFLICT DO NOTHING;
INSERT INTO mqextended.schema_migrations (version) VALUES (1) ON CONFLICT DO NOTHING;
COMMIT;
