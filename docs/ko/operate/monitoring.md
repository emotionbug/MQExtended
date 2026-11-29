# 모니터링

MQExtended는 Mosquitto의 `$SYS` 토픽, MQTT 브로커 제어 API, HTTP API와 함께 클러스터 상태 엔드포인트와 Prometheus 메트릭을 제공합니다.

## `$SYS` 토픽

`$SYS/broker/...`는 Mosquitto 2.1.4(`src/sys_tree.c`)와 동일한 토픽, 페이로드 형식, retain 플래그를 사용하므로 기존 대시보드가 그대로 작동합니다.

- `sys_interval`은 초 단위로 발행 주기를 지정합니다(기본값 `10`). `0`은 버전과 기타 시작 시 발행되는 토픽을 포함하여 `$SYS` 전체를 끕니다. SIGHUP으로 새 값을 적용합니다.
- `$SYS/broker/version`은 MQExtended가 재현하는 동작의 기준인 `mosquitto version 2.1.4`를 보고합니다. MQExtended 릴리스는 [클러스터 엔드포인트](#클러스터-상태)에서 확인할 수 있습니다.
- `$SYS/broker/heap/*`는 발행하지 않습니다. Mosquitto에서도 메모리 추적 기능이 있는 빌드에서만 발행합니다.

클러스터의 트리는 구독자가 연결된 노드가 아니라 클러스터 전체를 나타냅니다. Raft 리더는 각 샘플을 로그를 통해 발행합니다. 클라이언트, 구독, retained 메시지 수는 복제된 상태에서 가져오고, 메시지와 바이트 카운터는 메시를 통해 수집한 각 노드의 카운터를 합산합니다. 노드가 중단되어도 마지막으로 보고한 누적값을 유지하므로 카운터가 줄어들지 않습니다. 현재 소켓 수에는 응답한 노드만 반영됩니다. 최신 트리가 복제 상태에 포함되므로 리더가 바뀌어도 retained `$SYS` 값이 노드마다 달라지지 않고 유지됩니다.

시스템 시계가 뒤로 이동해도 클러스터의 `$SYS` 발행이 중단되거나 발행된 샘플의 가동 시간이 감소하지 않습니다. HTTP `/api/v1/systree` 엔드포인트는 샘플 사이의 가동 시간을 로컬 시스템 시계로 계산하므로 그 수치는 마지막으로 커밋된 샘플의 값까지 떨어질 수 있습니다.

## MQTT 브로커 제어 API

읽기 전용 엔드포인트를 노출하려면 브로커를 시작하기 전에 [MQExtended 브로커 설정](configuration.md)에서 `"enable_control_api": true`를 지정하세요. Mosquitto 2.1.4와 마찬가지로 SIGHUP은 다른 설정을 다시 불러오지만 이 엔드포인트의 활성화 여부는 바꾸지 않습니다. 클러스터에서는 이 요청을 받아야 하는 각 노드에 설정하세요.

`$CONTROL/broker/v1/response`를 구독하고 `$CONTROL/broker/v1`에 발행하세요. 예를 들면 다음과 같습니다.

```json
{"commands":[{"command":"listListeners","correlationData":"inventory-1"},{"command":"listPlugins"}]}
```

`listListeners`는 요청을 받은 노드에서 바인딩한 리스너의 설정을 보고합니다. `listPlugins`는 등록된 플러그인 이름과 제어 엔드포인트를 보고하며 설정 경로, 자격 증명, 플러그인 옵션은 보고하지 않습니다. `responses` 배열은 처리된 명령마다 결과를 하나씩 담고, JSON 문자열로 전달된 `correlationData`를 그대로 돌려줍니다.

브로커 조회가 허용된 클라이언트에만 요청 토픽의 쓰기 권한을 부여하세요. 응답은 retained가 아닌 QoS 0 메시지로 발행되며, 요청자뿐 아니라 응답 토픽을 읽을 수 있는 모든 구독자가 볼 수 있습니다. 인가된 요청이 비활성화되었거나 알 수 없는 엔드포인트를 대상으로 하면 요청자만 `{"error": "endpoint not available"}`를 받으며, 이때는 구독이 필요하지 않습니다.

## HTTP API

`"protocol": "http_api"`로 설정한 리스너 객체가 Mosquitto의 HTTP API(`src/http_api.c`)를 제공합니다. 예를 들어 `{"port": 9883, "host": "127.0.0.1", "protocol": "http_api", "listener_allow_anonymous": true}`를 `listeners`에 넣으면 루프백에서 익명 접근을 허용합니다. 적용되는 ACL이 있다면 해당 ACL도 요청을 허용해야 합니다. 브로커에는 MQTT 리스너도 필요합니다.

| 경로 | 내용 |
| --- | --- |
| `/api/v1/version` | Mosquitto 2.1.4와 같은 버전 객체 |
| `/api/v1/listeners` | 시작 순서대로 나열한 바인딩된 리스너. SIGHUP은 기존 세션에 알리기 전에 새 익명 접근 설정을 공개합니다. |
| `/api/v1/systree` | 현재 `$SYS` 트리를 담은 하나의 JSON 객체 |
| `/api/v1/mqx/cluster` | MQExtended: 아래의 클러스터 상태 |
| `/api/v1/mqx/ready` | MQExtended: 노드가 MQTT 클라이언트를 받아들이면 `200`, 아니면 `503` |
| `/api/v1/mqx/live` | MQExtended: 최근 2분 내에 로컬 제어 루프가 실행됐고 로컬 브로커가 1초 제한의 런타임 및 Raft 검사에 응답하면 `200`, 아니면 `503`을 반환합니다. 쿼럼, 리더, 서비스 리스는 필요하지 않습니다. API를 계속 제공하는 퇴역 노드는 Raft 코어를 실행할 필요가 없습니다. |
| `/metrics` | MQExtended: 아래의 Prometheus 텍스트 형식 |
| 그 외 | 리스너의 `http_dir`가 설정되어 있다면 해당 디렉터리의 파일 |

접근 방식은 Mosquitto와 같습니다. `GET`만 허용하며 HTTP Basic 자격 증명은 실제 적용되는 `password_file`로 확인합니다. 자격 증명이 없는 요청에는 익명 접근이 필요합니다. 이 리스너의 `listener_allow_anonymous` 또는 전역 `allow_anonymous`로 제어합니다. `acl_file`을 설정했다면 해당 사용자에게 요청 경로의 `read` 권한을 부여해야 합니다. `certfile`과 `keyfile`을 설정하면 HTTPS가 활성화됩니다. 설정 파일이 아예 없으면 Mosquitto의 로컬 전용 모드는 `127.0.0.1:9883`에서 API를 열며, MQExtended도 동일하게 동작합니다.

API는 요청 헤더를 읽는 데 20초, 요청을 처리하는 데 20초를 허용합니다. 응답 쓰기가 20초 동안 진행되지 않으면 시간 초과가 발생하지만, 계속 진행 중인 다운로드에는 전체 시간 제한이 없습니다. 프로브 설정은 [Kubernetes](../install/kubernetes.md#재시작과-업그레이드)와 [systemd](../install/migrate-from-mosquitto.md#4-mosquitto-대신-mqextended-실행)를 참조하세요.

## 클러스터 상태

`/api/v1/mqx/cluster`는 이 노드가 보는 상태를 JSON으로 반환합니다. MQExtended 버전, 적용된 멤버십(세대 번호, 목표 멤버와 현재 멤버의 역할 및 생존 상태, 퇴역 ID, 변경이 거부된 이유), `storage_pressure`(적용된 상태에서 스토리지 압박을 보고한 멤버 ID), Raft 진행 상태(임기, 리더, 마지막 로그 인덱스, 커밋 및 적용 인덱스)가 포함됩니다. 멤버십에는 활성 [상태 버전](upgrades.md#상태-버전)이 `state_version`(새 클러스터에서 첫 리스 전에는 `0`)으로, 각 멤버가 마지막으로 알린 범위가 `state_versions`(`[oldest, newest]`, 또는 멤버가 아직 리스를 갱신하지 않았다면 `null`)로 포함됩니다. 단독 브로커는 `{"mode":"standalone", ...}`로 응답합니다. 이 엔드포인트에서 [멤버십 변경](cluster.md#멤버십-변경)이나 [롤링 업그레이드](upgrades.md#클러스터-롤링-업그레이드)가 수렴하는 과정을 확인하세요. 제거된 노드도 이 엔드포인트를 계속 제공합니다.

## Prometheus 메트릭

`/metrics`에는 다른 API 경로와 동일한 자격 증명이 필요합니다. 이 프로세스의 연결, 패킷, 바이트, 제안 지연 시간과 복제된 상태의 게이지(세션, 구독, retained 메시지, Raft 인덱스)를 보고합니다. 모든 노드에서 메트릭을 수집하고 Prometheus에서 집계하세요. `$SYS`와 달리 노드별 수치입니다.

`mqx_cluster_clock_offset_seconds`는 이 노드의 시스템 시계에서 [클러스터 MQTT 시간](cluster.md#mqtt-만료-시계) 추정치를 뺀 값입니다. 양수면 시스템 시계가 앞선 것입니다. 노드 간에 비교하세요. 한 노드의 오프셋만 크면 해당 노드의 로컬 시계가 다르다는 단서이고, 클러스터 전체를 재시작한 뒤에는 비슷한 양의 오프셋이 나타날 수 있습니다. 단독 브로커에는 이 게이지가 없으며 클러스터에서도 첫 시계 값이 적용되기 전에는 표시되지 않습니다.

클러스터 노드에서 `mqx_raft_wal_appended_entries_total`과 `mqx_raft_wal_sync_batches_total`은 하나의 WAL 동기화 배치를 몇 개의 항목이 공유하는지 보여 줍니다. `mqx_raft_wal_sync_seconds_total`은 WAL 파일을 동기화하는 데 걸린 시간을 기록합니다. `mqx_raft_wal_sync_max_seconds`, `mqx_raft_wal_write_max_seconds`, `mqx_raft_wal_queue_wait_max_seconds`를 제안 지연 시간과 비교해 파일 시스템 동기화가 오래 걸리는지, 쓰기나 WAL 작업자 대기 시간이 긴지 구분하세요. 최댓값은 수집 주기 단위가 아니라 노드가 시작된 이후 완료한 작업을 기준으로 합니다.

`mqx_raft_snapshot_size_bytes`는 이 노드의 현재 `snapshot.mpk` 크기이며, 첫 스냅샷 전에는 0입니다. 멤버 중 가장 작은 `cluster.max_snapshot_size`에 도달하기 훨씬 전에 경보가 울리도록 설정하세요. `mqx_storage_available_bytes`는 `cluster.data_dir`가 있는 볼륨의 여유 공간이고, `mqx_storage_reserve_bytes`는 노드가 예비 공간으로 미리 할당한 바이트 수입니다. 어느 노드에서든 `mqx_storage_pressure`가 1이면 알림을 보내세요(0은 해당 노드에 스토리지 압박이 없음을 뜻합니다). 클라이언트에 어떤 영향이 있는지는 [스토리지와 상태 증가](cluster.md#스토리지와-상태-증가)를 참조하세요.

`mqx_raft_state_version`은 이 노드가 적용한 활성 상태 버전입니다. [롤링 업그레이드](upgrades.md#클러스터-롤링-업그레이드)가 끝나면 모든 노드에서 이 값이 올라갑니다. 값이 올라가지 않은 노드는 아직 변경을 적용하지 않은 것입니다.
