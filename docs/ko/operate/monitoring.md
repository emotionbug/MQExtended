# 브로커 모니터링

새 연결을 보낼 때는 준비 상태를, 프로세스 재시작을 판단할 때는 생존 상태를 봅니다. HTTP 검사만으로 MQTT 발행과 권한까지 확인할 수는 없습니다. 구독자에게 메시지가 도착하는지도 확인하세요.

## HTTP API

리스너를 지정하지 않으면 `127.0.0.1:9883`에 로컬 API가 열립니다. 직접 지정할 때는 `http_api`도 넣어야 합니다. [Linux 예제](../../../packaging/linux/mqextended.json)에는 MQTT만 있고, [Helm](../install/kubernetes.md#설치와-확인)은 상태 확인용 리스너에서 준비·생존 경로만 허용합니다.

Linux 예제에 진단용 리스너를 추가하는 예입니다. 기존 설치라면 MQTT 인증과 저장 설정을 유지한 채 `http_api` 항목만 추가하세요.

```json
{
  "per_listener_settings": true,
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true},
    {"port": 9883, "host": "127.0.0.1", "protocol": "http_api", "listener_allow_anonymous": true}
  ]
}
```

익명 진단은 루프백에서만 허용하세요. HTTP 리스너 외에 MQTT나 WebSocket 리스너가 하나 이상 필요합니다. 목록을 변경한 후에는 재시작하세요. HTTP 포트 바인딩에 실패해도 MQTT는 시작할 수 있으므로 별도로 확인합니다.

```sh
curl -fsS http://127.0.0.1:9883/api/v1/mqx/live
curl -fsS http://127.0.0.1:9883/api/v1/mqx/ready
curl -fsS http://127.0.0.1:9883/api/v1/mqx/cluster
curl -fsS http://127.0.0.1:9883/metrics
```

| GET 경로 | 응답 |
| --- | --- |
| `/api/v1/mqx/live` | 로컬 처리 루프와 브로커가 응답하면 `200 live`, 아니면 503 |
| `/api/v1/mqx/ready` | 새 작업을 받을 수 있으면 `200 ready`. [메모리 부족](configuration.md#메모리-사용량-제어), [저널 한도](configuration.md#용량과-전달-제한), DB 임대 상실 시 503 |
| `/api/v1/mqx/cluster` | [모드와 버전, DB 상태](#클러스터-상태) |
| `/metrics` | [Prometheus 지표](#prometheus-지표) |
| `/api/v1/version` | Mosquitto 호환 버전 |
| `/api/v1/listeners` | 시작 순서에 따른 리스너와 현재 익명 접근 설정 |
| `/api/v1/systree` | 현재 `$SYS` 트리의 JSON |

GET만 지원합니다. `http_dir`을 지정하면 다른 경로는 정적 파일을 제공할 수 있습니다. 원격 접근은 `certfile`, `keyfile`로 HTTPS를 켜고 `password_file`과 HTTP Basic 인증을 사용하세요. 자격 증명이 없으면 익명 접근이 허용되어야 합니다. ACL을 쓴다면 맨 앞 슬래시를 포함한 각 경로에 `read` 권한을 줍니다.

헤더 읽기와 요청 처리의 제한 시간은 각각 20초입니다. 응답 쓰기가 20초간 진행되지 않아도 종료합니다. 상태 확인은 더 짧게 설정하세요.

## 클러스터 상태

`mode`는 `standalone` 또는 `shared_database`입니다. `mqx_version`은 MQExtended 버전입니다. SQL 모드에서는 한 대도 `shared_database`로 표시되고 다음 필드가 추가됩니다.

| 필드 | 의미 |
| --- | --- |
| `node_id` | 요청을 받은 브로커 ID |
| `connected` | 이 브로커의 DB 임대가 유효한지 여부 |
| `applied_index` | 이 브로커가 적용한 마지막 저널 위치. MQTT 테이블에 반영한 위치와 다를 수 있음 |

위치는 연속된 숫자가 아닙니다. 차이를 미처리 메시지 건수로 해석하지 마세요. [SQL 조회 예제](../reference/database.md#mqtt-데이터-조회)에서 테이블에 반영되지 않은 항목 수를 확인할 수 있습니다.

## Prometheus 지표

브로커별로 수집합니다. 프로세스가 지표를 내보내기 전에 종료될 수도 있으므로 수집 실패도 경보 대상으로 두세요. 공유 상태는 노드별 값을 합산하지 않습니다.

| 확인 항목 | 지표 |
| --- | --- |
| DB 연결과 적용 위치 | `mqx_db_connected`, `mqx_db_apply_index` |
| 쓰기 지연 | 일괄 처리 대기 `mqx_db_proposal_queue_seconds`와 처리 시간 `mqx_db_proposal_duration_seconds` 비교. DB 잠금과 커밋 지연은 별도로 확인 |
| 트래픽 | `mqx_connections`, `mqx_messages_received_total`, `mqx_messages_sent_total`, `mqx_bytes_received_total`, `mqx_bytes_sent_total`의 변화량 |
| 저장 건수 | `mqx_sessions`, `mqx_subscriptions`, `mqx_shared_subscriptions`, `mqx_retained_messages` |
| 한도 사용량 | `mqx_retained_bytes`, `mqx_queued_messages`, `mqx_queued_bytes`. 크기는 본문 기준이며 RSS나 DB 파일 크기가 아님 |
| 정리 | `mqx_sessions_expired_total`, 주기적으로 지운 `mqx_retained_expired_total`, 이 노드가 지운 저널 행 `mqx_db_journal_pruned_total` |
| DB 적체 | `mqx_db_journal_entries`, `mqx_db_journal_bytes`, 가장 느린 노드가 아직 적용하지 못한 `mqx_db_journal_lag_entries`, 신규 작업 중단 여부 `mqx_db_journal_pressure` |
| 필요할 때 읽는 데이터 | 메모리에 본문을 두지 않은 전달 건수 `mqx_db_parked_deliveries`, 재조회를 포함한 전달·Retained 조회 누계 `mqx_db_demand_rows_total` |

단독 모드에서는 DB 지표가 없습니다. DB 디스크, 백업과 커밋 지연은 따로 모니터링하세요. 실제 전달 지연은 [성능 측정](performance.md)에서 확인합니다.

## `$SYS` 토픽

`sys_interval`의 기본값은 10초입니다. 0이면 시작 토픽도 발행하지 않습니다. 설정을 다시 읽으면 반영됩니다. `$SYS/broker/version`은 호환성을 위해 `mosquitto version 2.1.4`를 보고합니다. `$SYS/broker/heap/*`은 발행하지 않습니다.

SQL에서는 조정 노드가 각 노드의 최신 측정값을 모아 트리 하나를 발행합니다. 임대가 만료된 노드는 제외합니다. 시스템 시계가 뒤로 움직여도 발행을 멈추거나 가동 시간을 줄이지 않습니다. HTTP는 측정 사이에 로컬 시간으로 가동 시간을 추정하며 마지막 커밋값을 사용할 수 있습니다.

## MQTT 브로커 제어 API

요청을 받을 브로커에 `"enable_control_api": true`를 설정하고 시작합니다. `$CONTROL/broker/v1/response`를 먼저 구독하고 `$CONTROL/broker/v1`에 다음 JSON을 발행합니다.

```json
{"commands":[{"command":"listListeners","correlationData":"inventory-1"},{"command":"listPlugins"}]}
```

`listListeners`는 해당 노드의 리스너를, `listPlugins`는 플러그인 이름과 제어 주소를 반환합니다. 옵션, 경로, 인증 정보는 제외합니다. `responses` 배열은 문자열 `correlationData`를 돌려줍니다.

두 토픽 모두 권한을 제한하세요. 응답은 보관하지 않는 QoS 0이며 권한이 있는 **모든** 응답 구독자에게 보입니다. 사용할 수 없는 엔드포인트에 권한 있는 요청을 보내면 요청자에게만 구독 여부와 관계없이 `{"error": "endpoint not available"}`을 보냅니다.
