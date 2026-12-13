CREATE TABLE mqextended_head (
    singleton NUMBER(1) PRIMARY KEY CHECK (singleton=1), version NUMBER(19) NOT NULL, settings BLOB NOT NULL,
    pos NUMBER(19) DEFAULT 0 NOT NULL, snapshot_pos NUMBER(19) DEFAULT 0 NOT NULL, snapshot BLOB,
    CHECK (snapshot_pos BETWEEN 0 AND pos)
);
CREATE TABLE mqextended_journal (
    pos NUMBER(19) PRIMARY KEY, data BLOB NOT NULL
);
CREATE TABLE mqextended_nodes (
    id NUMBER(19) PRIMARY KEY, token RAW(16) NOT NULL, applied NUMBER(19) NOT NULL,
    expires TIMESTAMP WITH TIME ZONE NOT NULL, node_sample BLOB
);
