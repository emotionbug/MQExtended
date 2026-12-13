# DBA용 스키마와 SQL

브로커 테이블을 직접 설치하거나 운영 중인 DB를 조회할 때 쓰는 문서입니다. 인증과 TLS는 [DB 연결](../operate/cluster.md)을 참고하세요. 현재 SQL 스키마는 **버전 1**입니다. [브로커 상태 버전](../operate/upgrades.md#상태-버전)은 별도로 확인합니다.

## DDL 직접 적용

모든 브로커에 `shared_database.schema_mode: manual` 또는 Helm의 `database.schemaMode: manual`을 지정합니다. 이 모드에서는 시작할 때 스키마를 검사하지만 DDL을 실행하지 않습니다. DBA 계정은 브로커에 주지 마세요.

### 1. 설치할 빌드의 SQL 준비

| 엔진 | 초기 설치 파일 | 테이블 이름 예시 |
| --- | --- | --- |
| PostgreSQL | [sql/postgresql/001_initial.sql](../../../sql/postgresql/001_initial.sql) | `mqextended.sessions` |
| MySQL, MariaDB | [sql/mysql/001_initial.sql](../../../sql/mysql/001_initial.sql) | `mqextended_sessions` |
| Oracle | [sql/oracle/001_initial.sql](../../../sql/oracle/001_initial.sql) | 브로커 스키마의 `mqextended_sessions` |

Linux 배포 파일은 `share/mqextended/sql/`, 컨테이너는 `/usr/share/mqextended/sql/`에 SQL이 있습니다. DB 로그인 없이 바이너리에서 전체 SQL을 추출할 수도 있습니다.

```sh
mqextended --print-schema postgresql > mqextended.sql
```

엔진 이름은 `postgresql`, `mysql`, `mariadb`, `oracle`입니다. MySQL과 MariaDB는 같은 스크립트를 사용합니다.

### 2. 별도 세션에서 실행

**새 DB**라면 번호순으로 SQL 파일을 적용하거나 전체 SQL을 한 번 실행하세요. 첫 오류에서 멈춥니다. 예를 들어 PostgreSQL DB 소유자로 다음 명령을 실행합니다.

```sh
psql -X -v ON_ERROR_STOP=1 -d mqtt -f mqextended.sql
```

Oracle은 SQL*Plus에서 마지막 `/`까지 포함해 PL/SQL 블록을 실행합니다. **기존 DB**에서는 설치 이력과 [업그레이드 순서](../operate/upgrades.md#업그레이드-전)를 먼저 확인하세요. 버전 행을 고치거나 신규 설치용 전체 SQL을 업그레이드에 쓰지 마세요. 버전 번호만 바꾼다고 누락된 열이 복구되지 않습니다.

### 3. 브로커 계정에 권한 부여

PostgreSQL 예시의 `mqx`를 실제 브로커 계정으로 바꾸세요.

```sql
GRANT USAGE ON SCHEMA mqextended TO mqx;
GRANT SELECT ON mqextended.schema_migrations TO mqx;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    mqextended.head, mqextended.journal, mqextended.journal_lanes,
    mqextended.nodes, mqextended.mqtt_state,
    mqextended.sessions, mqextended.subscriptions, mqextended.messages,
    mqextended.retained_messages, mqextended.deliveries TO mqx;
```

MySQL, MariaDB, Oracle은 `mqextended_` 접두사를 붙인 테이블에 같은 권한을 줍니다. Oracle에서 로그인 계정이 테이블 소유자가 아니라면 전용 동의어 등으로 스키마 이름 없이 테이블에 접근할 수 있게 합니다. 수동 모드는 `CREATE`, `ALTER`, `DROP` 권한이 필요 없습니다.

### 4. 브로커 계정으로 확인

```sh
mqextended --check-schema -c /etc/mqextended/mqextended.json
```

`SQL schema version 1 is ready.`가 표시되면 설치 이력의 연속성, 필수 열 접근, `mqtt_state`의 초기 행을 확인한 것입니다. 이 명령은 설치, 브로커 등록, 쓰기 권한 검사, 저널 재생을 하지 않습니다. 한 대를 시작해 발행까지 확인한 다음 증설하세요.

## 테이블 안내

아래 11개 테이블은 브로커가 관리합니다. 조회에만 사용하고 세션, 구독, Retained 메시지 변경은 MQTT로 처리하세요.

| 테이블 | 내용 |
| --- | --- |
| `schema_migrations` | SQL 설치 버전과 시각 |
| `head` | 상태 버전, 공유 설정, 순차 쓰기 위치와 건수 |
| `journal_lanes` | 병렬 쓰기 위치와 건수. 브로커 종료 후에도 남을 수 있음 |
| `journal` | 복구나 다른 브로커에 필요한 변경 내역. 영구 메시지 보관소가 아님 |
| `nodes` | 노드 ID, 임대 기한, 적용 위치와 측정값 |
| `mqtt_state` | MQTT 테이블이 반영한 위치와 건수, 실행·보안·통계·AWS IoT 정보 |
| `sessions` | 클라이언트 ID, 담당 노드, 세션 세대, 만료·재접속 정보 |
| `subscriptions` | 세션별 필터, 순서, 구독 옵션 |
| `messages` | 본문과 속성. 여러 행이 같은 발행 메시지를 참조할 수 있음 |
| `retained_messages` | Retained 토픽, 재생 순서, 메시지 참조 |
| `deliveries` | 대기·전송 중 메시지, 수신 QoS 2 상태, 접근 판정 대기 건 |

## MQTT 데이터 조회

다음은 PostgreSQL 예입니다. 보통 1초마다 테이블 반영을 시도하므로 응답을 이미 받은 데이터도 아직 보이지 않을 수 있습니다. 여러 쿼리를 비교하려면 일관된 시점에서 조회하세요.

**설치 버전과 유효한 임대**

```sql
SELECT version, applied_at FROM mqextended.schema_migrations ORDER BY version;
SELECT id, expires, applied FROM mqextended.nodes
WHERE expires > CURRENT_TIMESTAMP ORDER BY id;
```

**아직 테이블에 반영되지 않은 저널 항목 수**. 위치는 건너뛸 수 있고 한 항목에 MQTT 작업이 여러 개 들어갑니다. 저널 전체 행 수에는 느린 노드를 위해 보관한 항목도 포함됩니다.

```sql
SELECT h.written + COALESCE((SELECT sum(written) FROM mqextended.journal_lanes), 0)
       - s.applied_count AS pending_entries
FROM mqextended.head h CROSS JOIN mqextended.mqtt_state s;
```

**세션과 구독**. `owner_node = 0`은 오프라인입니다.

```sql
SELECT s.client_id, s.owner_node, f.topic_filter, f.qos
FROM mqextended.sessions s
LEFT JOIN mqextended.subscriptions f USING (client_key)
ORDER BY s.client_id, f.sub_order;
```

**Retained 본문 크기와 전달 대기 건**. 본문이 만료된 뒤에도 패킷 ID가 필요할 수 있어 메시지 조회에 LEFT JOIN을 사용합니다.

```sql
SELECT r.topic, m.qos, octet_length(m.payload) AS payload_bytes
FROM mqextended.retained_messages r
JOIN mqextended.messages m USING (message_key);

SELECT s.client_id, d.queue_kind, d.packet_id, d.qos, d.phase, m.topic
FROM mqextended.deliveries d
JOIN mqextended.sessions s USING (client_key)
LEFT JOIN mqextended.messages m USING (message_key)
ORDER BY s.client_id, d.seq_no;
```

백업에는 저널과 설치 이력까지 [모든 테이블](../operate/backup-and-restore.md#sql-백업과-복원)을 포함하세요.
