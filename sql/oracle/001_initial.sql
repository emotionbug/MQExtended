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
            pos NUMBER(19) DEFAULT 0 NOT NULL, snapshot_pos NUMBER(19) DEFAULT 0 NOT NULL, snapshot BLOB,
            CHECK (snapshot_pos BETWEEN 0 AND pos)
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
        CREATE TABLE mqextended_schema_migrations (
            version NUMBER(19) PRIMARY KEY CHECK (version > 0),
            applied_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
        )
    ]');
    BEGIN
        EXECUTE IMMEDIATE 'INSERT INTO mqextended_schema_migrations (version) VALUES (1)';
    EXCEPTION
        WHEN DUP_VAL_ON_INDEX THEN NULL;
    END;
    COMMIT;
END;
/
