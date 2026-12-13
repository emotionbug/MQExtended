-- MQExtended SQL schema 1. Run the whole block in a dedicated session.
DECLARE
    PROCEDURE create_if_missing(ddl_text VARCHAR2) IS
    BEGIN
        EXECUTE IMMEDIATE ddl_text;
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE != -955 THEN RAISE; END IF;
    END;
BEGIN
    create_if_missing(q'[
        CREATE TABLE mqextended_head (
            singleton NUMBER(1) PRIMARY KEY CHECK (singleton=1), version NUMBER(19) NOT NULL, settings BLOB NOT NULL,
            pos NUMBER(19) DEFAULT 0 NOT NULL CHECK (pos >= 0),
            written NUMBER(19) DEFAULT 0 NOT NULL CHECK (written >= 0)
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_journal_lanes (
            lane NUMBER(19) PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
            pos NUMBER(19) DEFAULT 0 NOT NULL CHECK (pos >= 0),
            written NUMBER(19) DEFAULT 0 NOT NULL CHECK (written >= 0)
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_journal (
            pos NUMBER(19) PRIMARY KEY, data BLOB NOT NULL
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_nodes (
            id NUMBER(19) PRIMARY KEY, token RAW(16) NOT NULL, applied NUMBER(19) NOT NULL,
            expires TIMESTAMP WITH TIME ZONE NOT NULL, node_sample BLOB
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_mqtt_state (
            singleton NUMBER(19) PRIMARY KEY CHECK (singleton = 1),
            applied NUMBER(19) NOT NULL CHECK (applied >= 0),
            applied_count NUMBER(19) DEFAULT 0 NOT NULL CHECK (applied_count >= 0),
            runtime_data BLOB,
            security_data BLOB,
            telemetry_data BLOB,
            iot_data BLOB
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_sessions (
            client_key RAW(32) PRIMARY KEY,
            client_id CLOB NOT NULL,
            epoch NUMBER(19) NOT NULL,
            owner_node NUMBER(19) NOT NULL,
            persistent NUMBER(19) NOT NULL CHECK (persistent IN (0, 1)),
            expires_at NUMBER(19) NOT NULL,
            delivery_count NUMBER(19) NOT NULL,
            attributes BLOB NOT NULL
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_subscriptions (
            client_key RAW(32) NOT NULL,
            topic_filter CLOB NOT NULL,
            sub_order NUMBER(19) NOT NULL,
            qos NUMBER(19) NOT NULL CHECK (qos BETWEEN 0 AND 2),
            bridge NUMBER(19) NOT NULL,
            no_local NUMBER(19) NOT NULL,
            retain_as_published NUMBER(19) NOT NULL,
            identifier NUMBER(19) NOT NULL,
            rotation_order NUMBER(19) NOT NULL CHECK (rotation_order >= 0),
            PRIMARY KEY (client_key, sub_order),
            FOREIGN KEY (client_key) REFERENCES mqextended_sessions(client_key) ON DELETE CASCADE
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_messages (
            message_key RAW(32) PRIMARY KEY,
            topic CLOB NOT NULL,
            qos NUMBER(19) NOT NULL CHECK (qos BETWEEN 0 AND 2),
            retain_flag NUMBER(19) NOT NULL,
            payload BLOB NOT NULL,
            attributes BLOB NOT NULL
        )
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_retained_messages (
            topic_key RAW(32) PRIMARY KEY,
            topic CLOB NOT NULL,
            message_key RAW(32) NOT NULL,
            path_order BLOB NOT NULL,
            FOREIGN KEY (message_key) REFERENCES mqextended_messages(message_key)
        )
    ]');
    create_if_missing(q'[
        CREATE INDEX mqx_retained_msg ON mqextended_retained_messages(message_key)
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_deliveries (
            client_key RAW(32) NOT NULL,
            seq_no NUMBER(19) NOT NULL,
            queue_kind VARCHAR2(20) NOT NULL,
            packet_id NUMBER(19) NOT NULL,
            qos NUMBER(19) NOT NULL CHECK (qos BETWEEN 0 AND 2),
            phase VARCHAR2(20) NOT NULL,
            duplicate_flag NUMBER(19) NOT NULL,
            message_key RAW(32),
            attributes BLOB NOT NULL,
            PRIMARY KEY (client_key, seq_no),
            FOREIGN KEY (client_key) REFERENCES mqextended_sessions(client_key) ON DELETE CASCADE,
            FOREIGN KEY (message_key) REFERENCES mqextended_messages(message_key)
        )
    ]');
    create_if_missing(q'[
        CREATE INDEX mqx_deliveries_msg ON mqextended_deliveries(message_key)
    ]');
    create_if_missing(q'[
        CREATE TABLE mqextended_schema_migrations (
            version NUMBER(19) PRIMARY KEY CHECK (version > 0),
            applied_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
        )
    ]');
    BEGIN
        EXECUTE IMMEDIATE 'INSERT INTO mqextended_mqtt_state (singleton, applied) VALUES (1, 0)';
    EXCEPTION
        WHEN DUP_VAL_ON_INDEX THEN NULL;
    END;
    BEGIN
        EXECUTE IMMEDIATE 'INSERT INTO mqextended_schema_migrations (version) VALUES (1)';
    EXCEPTION
        WHEN DUP_VAL_ON_INDEX THEN NULL;
    END;
    COMMIT;
END;
/
