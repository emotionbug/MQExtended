# 운영 방식 선택

먼저 MQTT 데이터를 어디에 저장할지 결정하세요. SQL로 시작하면 나중에 브로커 수를 바꿀 수 있습니다.

| 운영 방식 | JSON 설정 | 재시작 후 남는 데이터 |
| --- | --- | --- |
| SQL을 공유하는 브로커 한 대 이상 | `shared_database`(기본값) | 영속 세션, 대기 메시지 등 DB에 커밋한 상태 |
| 한 대에서 파일로 저장 | `"standalone": true, "persistence": true` | 마지막으로 저장한 상태 |
| 일회성 테스트 | `"standalone": true` | 세션과 메시지가 남지 않음 |

## 공유 DB

브로커마다 서로 다른 양의 정수 `node_id`를 지정하고 같은 쓰기용 DB에 연결합니다. 각 브로커는 라우팅 정보와 사용 중인 데이터를 메모리에 두고 오프라인 큐와 Retained 본문은 [필요할 때 조회](internals/data-model.md#복구)합니다. 브로커를 늘리면 더 많은 연결을 받을 수 있지만, 데이터가 브로커별로 분할되지는 않습니다.

```text
                            ┌─ broker 1 ─┐
clients ── service address ─┤            ├─ writable SQL database
                            └─ broker 2 ─┘
```

로드 밸런서나 Kubernetes Service는 [준비된 브로커](operate/monitoring.md)에 새 연결을 보냅니다. 장애가 나면 기존 TCP 연결은 끊깁니다. 클라이언트가 같은 ID로 재접속해 세션을 재개해야 다른 브로커에서 이어받습니다. Clean Start는 기존 세션을 지웁니다. 브로커가 클라이언트 대신 재접속할 수는 없습니다.

DB에 연결할 수 있으면 브로커 한 대만으로도 동작합니다. DB 장애가 나면 서로 다른 상태를 로컬에 기록하는 대신 서비스를 중단합니다. DB의 고가용성과 백업도 준비하세요. [Linux](install/linux.md)와 [Kubernetes](install/kubernetes.md) 모두 [같은 DB 설정](operate/cluster.md)을 씁니다.

## DB 없이 한 대만 실행

[로컬 예제](../../README.ko.md#db-없이-실행해-보기)는 임시 실행용입니다. 재시작 후에도 데이터를 남기려면 [파일 저장](operate/backup-and-restore.md#단독-브로커)을 켜세요. 비정상 종료 시 마지막 저장 이후 변경분은 유실될 수 있습니다. 파일 하나를 두 프로세스에서 공유하지 마세요.

`standalone`을 바꿔도 `.mqx` 파일과 SQL 사이에서 데이터가 이동하지 않습니다. [Mosquitto 가져오기](install/migrate-from-mosquitto.md#5-데이터-이전)는 Mosquitto DB 전용입니다.

## Mosquitto에서 이전

클라이언트의 프로토콜과 주소를 유지하면서 `mosquitto.conf`를 [JSON으로 바꾸고](operate/configuration.md) [기본 제한](reference/mosquitto-compatibility.md#기본값)이 오프라인 사용 패턴에 맞는지 확인하세요. 비밀번호, ACL, Dynamic Security 파일은 읽지만 임의의 C 플러그인은 로드하지 않습니다. 전환 전에 [이전 절차](install/migrate-from-mosquitto.md)를 확인하세요.
