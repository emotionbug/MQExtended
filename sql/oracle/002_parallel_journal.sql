-- Stop all version 1 writers before applying this migration.
DECLARE
    PROCEDURE install(ddl_text VARCHAR2, already_present NUMBER) IS
    BEGIN
        EXECUTE IMMEDIATE ddl_text;
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE != already_present THEN RAISE; END IF;
    END;
BEGIN
    install(q'[
        CREATE TABLE mqextended_journal_lanes (
            lane NUMBER(19) PRIMARY KEY CHECK (lane >= 0 AND lane < 64),
            pos NUMBER(19) DEFAULT 0 NOT NULL, written NUMBER(19) DEFAULT 0 NOT NULL
        )
    ]', -955);
    install('ALTER TABLE mqextended_head ADD written NUMBER(19) DEFAULT 0 NOT NULL', -1430);
    install('ALTER TABLE mqextended_mqtt_state ADD applied_count NUMBER(19) DEFAULT 0 NOT NULL', -1430);
    EXECUTE IMMEDIATE 'UPDATE mqextended_head SET written=pos WHERE written=0 AND pos>0';
    EXECUTE IMMEDIATE 'UPDATE mqextended_mqtt_state SET applied_count=applied WHERE applied_count=0 AND applied>0';
    BEGIN
        INSERT INTO mqextended_schema_migrations (version) VALUES (2);
    EXCEPTION
        WHEN DUP_VAL_ON_INDEX THEN NULL;
    END;
    COMMIT;
END;
/
