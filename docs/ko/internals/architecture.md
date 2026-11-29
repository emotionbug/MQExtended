# 아키텍처

MQExtended는 와이어 형식부터 클러스터까지 여러 계층으로 구성된 Rust 크레이트 집합입니다. 브로커 로직은 단독으로 실행되는지 클러스터에서 실행되는지 알 필요가 없습니다. 복제 로그 인터페이스로 상태를 읽고 쓰며, 단일 노드 구현은 로컬에서 동작합니다.

```text
clients ── L4 address (owned by the network) ──┬── node A ─┐
                                               ├── node B ─┼── replicated log (Raft): every node applies every command
                                               └── node C ─┘
each node:
  mqx-server   JSON broker config, listeners: TCP / TLS / WebSocket (mqx-ws), PROXY protocol (mqx-proxy)
    └ mqx-broker   sessions, QoS flows, retained, will, keepalive
        ├ mqx-auth    password_file / acl_file decisions; third-party plugin contract
        ├ mqx-extauth mosquitto-auth-plug and mosquitto-go-auth ports, back-end clients (wired in by mqx-server)
        ├ mqx-codec   MQTT 3.1 / 3.1.1 / 5 wire format
        ├ mqx-topic   validation, matching, subscription index
        └ mqx-cluster replicated state machine (Raft) + mesh RPC
```

## 역할 분담

| 크레이트 | 담당 기능 |
| --- | --- |
| `mqx-topic` | Mosquitto와 동일한 토픽 검증과 매칭, 라우팅에 사용하는 구독 인덱스 |
| `mqx-codec` | MQTT 3.1 / 3.1.1 패킷 인코딩과 디코딩(`v5`에서는 MQTT 5도 처리), 프로토콜별 Mosquitto 와이어 형식 검증. I/O는 수행하지 않습니다. |
| `mqx-auth` | `password_file`과 `acl_file` 로드. Mosquitto의 내장 플러그인과 동일하게 허용 / 거부 / 무시로 응답합니다. |
| `mqx-extauth` | `mqx-auth`의 플러그인 규약을 따르는 타사 인증 플러그인의 Rust 이식 구현과 백엔드 클라이언트(HTTP, SQL, LDAP, Redis, memcached, MongoDB, gRPC). 인가를 위해 백엔드 I/O를 수행하는 유일한 크레이트입니다. |
| `mqx-proxy` | Mosquitto의 `enable_proxy_protocol`과 동일한 방식으로 PROXY 프로토콜 v1/v2 헤더와 TLS TLV를 읽습니다. 파서는 I/O를 수행하지 않습니다. |
| `mqx-ws` | Mosquitto의 내장 핸드셰이크 규칙으로 HTTP를 WebSocket으로 업그레이드하고, MQTT 바이트 스트림을 `AsyncRead`/`AsyncWrite`로 노출합니다. |
| `mqx-broker` | 연결별 프로토콜 엔진, 세션 수명 주기, 전달을 담당합니다. 상태에는 복제 로그 인터페이스로만 접근합니다. |
| `mqx-cluster` | openraft 기반 범용 복제 상태 머신(내구성 있는 로그, 스냅샷, 부트스트랩), 노드 리스, 노드 간 메시 RPC를 담당합니다. MQTT에 의존하지 않습니다. |
| `mqx-server` | `mqextended` 바이너리. [MQExtended 브로커 설정](../operate/configuration.md)(JSON), 리스너, TLS, 시그널을 처리하고 위 크레이트를 연결합니다. |
| `mqx-difftest` | 테스트 전용입니다. 같은 시나리오를 Mosquitto와 `mqextended`에서 실행하고 클라이언트 통신 기록을 비교합니다. |

하위 크레이트는 상위 크레이트에 의존하지 않습니다. `mqx-codec`, `mqx-topic`, `mqx-auth`와 `mqx-proxy`의 파서는 I/O를 수행하지 않으므로 소켓 없이 동등성 테스트를 실행할 수 있습니다. `mqx-cluster`는 특정 상태 머신에 종속되지 않으므로 브로커는 Raft 없이, 클러스터는 MQTT 없이 테스트할 수 있습니다.

## 요청 흐름

- **노드 B에서 CONNECT.** `mqx-auth`로 인증한 다음, 새 연결 에포크와 함께 클라이언트 ID의 클레임을 커밋합니다. 모든 노드가 클레임을 적용하며, 이전 에포크를 가진 노드는 해당 연결을 닫습니다(세션 인계). B는 적용된 상태에서 가져온 `session_present`를 CONNACK에 담아 응답합니다. 그런 다음 B 자신이 클레임을 적용하면서 연결이 등록되기 전에 이미 보냈을 수 있는 후속 동작을 기다리지 않고, 대기 중인 인박스 상태를 직접 가져옵니다.
- **노드 X에서 PUBLISH.** 메시지와 구독자마다 두 경로 중 하나를 선택합니다.
  - *빠른 경로* — retained가 아닌 QoS 0/1 메시지로, 수신자가 모두 clean session을 사용하고 공유 구독 그룹의 순환 배정이 없는 경우입니다. X는 복제된 구독과 ACL을 확인하고, 로컬에서 매칭되는 대상에게 직접 전달하며, 원격에서 매칭되는 대상에게는 메시를 통해 보냅니다. 발행 전용 연결은 버퍼에 연달아 쌓인 발행 메시지가 같은 원격 노드로 향하면 순서를 보장하는 하나의 피어 세션에서 파이프라인으로 보낼 수 있습니다. 프레임마다 적용 인덱스와 소유권을 별도로 확인합니다. 송신자는 경로를 바꾸거나 내구성이 필요한 작업을 처리하기 전에 모든 핸들러가 끝날 때까지 기다립니다. 처리 결과가 불확실한 일괄 전송은 재실행하지 않습니다. 합의 라운드는 필요하지 않습니다.
  - *복제 경로* — 노드가 사라져도 살아남아야 하는 모든 상태에 사용합니다. retained 메시지 갱신, 영속 구독자의 인박스, 공유 구독(어디서나 같은 라운드 로빈 대상을 선택하도록), QoS 2, 세션 및 Will 메시지 타이머가 여기에 해당합니다. X가 명령을 커밋하면 모든 노드가 적용하고 각자 연결된 클라이언트에 필요한 동작을 수행합니다. 레거시 QoS 1 구독자는 이미 커밋된 전달 여러 건을 한 번의 소켓 쓰기로 받을 수 있습니다. 큐가 가득 차 있어도 이미 소켓에 써 넣은 연속 메시지에 대한 PUBACK은 한 번의 커밋으로 처리할 수 있습니다. ACK 하나마다 전송 가능한 다음 메시지가 순서대로 전송 대상으로 올라갑니다. 아직 전송하지 않았거나 일치하지 않는 패킷 ID 또는 제어 패킷을 만나기 전에 일괄 처리를 멈춥니다.

  SUBSCRIBE, UNSUBSCRIBE와 ACL 변경은 커밋한 뒤 응답 시점을 제한합니다. 살아 있는 모든 노드가 변경을 적용할 때까지 응답을 보류하므로 빠른 경로가 오래된 인덱스로 라우팅하는 일은 없습니다. 응답하지 않는 피어가 있으면 클라이언트 요청을 실패시키지 않고 해당 피어의 리스가 만료될 때까지 기다립니다.
- **타사 플러그인 ACL.** 백엔드 응답은 결정적이지 않으므로 `State::apply`는 플러그인을 호출하지 않습니다. 연결을 처리하는 노드는 PUBLISH 또는 SUBSCRIBE를 제안하기 전에 플러그인에 질의한 뒤 인가 판정을 작업과 함께 커밋합니다. 적용 시점에 판정을 알 수 없는 전달이나 Will 메시지는 `ResolveVerdicts` 명령으로 판정이 전달될 때까지 복제 상태에서 기다립니다. 세션을 담당하는 노드가 판정을 요청하며, 해당 노드가 다운되면 리더가 요청합니다. 재사용할 수 있는 판정은 복제 캐시에 보관합니다([인증 플러그인](../security/auth-plugins.md#클러스터에서)).
- **노드 손실.** 노드 리스는 복제 상태입니다. 리스가 만료되면 클러스터는 해당 노드의 `Down` 이벤트를 커밋합니다. 모든 노드가 같은 인덱스에서 이를 적용하고, 사라진 노드에 연결되어 있던 클라이언트의 Will 메시지가 한 번만 발행되도록 처리하며, 임시 세션은 제거하고 다른 노드에서 다시 연결할 수 있도록 영속 세션은 유지합니다. 과반을 잃으면 쓰기가 중단됩니다. 단, [자동 복구](../operate/cluster.md#자동-복구)를 켰다면 살아남은 노드가 자신이 적용한 상태에서 voter(투표 멤버)가 하나인 새 분기를 시작하고, 돌아온 노드는 채택되지 않은 분기를 버리고 다시 합류합니다.
- **결과가 불확실한 쓰기.** 요청 도중 리더를 잃어 커밋 여부를 알 수 없으면 브로커는 재시도하지 않고 해당 클라이언트의 연결을 닫습니다. 재전송 여부는 MQTT 자체 규칙(재연결 시 DUP)이 결정하므로 재시도로 인해 같은 QoS 0 메시지가 두 번 전달되는 일은 없습니다.

단독 모드(`cluster` 객체 없음)는 메모리 로그에 같은 상태 머신을 적용합니다. Mosquitto와 마찬가지로 단독 모드에서는 상태 영속화가 기본적으로 꺼져 있습니다. 영속 세션은 항상 인박스를 사용하므로 클러스터에서 장애 조치가 일어난 뒤에는 어느 노드가 세션을 맡았는지가 더 이상 중요하지 않습니다. 상태는 [데이터 모델](data-model.md)을, 이 경로들의 성능을 측정하는 방법은 [성능](../operate/performance.md)을 참고하세요.

단독 모드에서도 메시지가 연이어 발행될 때 연결된 구독자의 처리 여유를 고려합니다. clean session 구독자의 큐에 두 번째 전송 윈도에 해당하는 메시지가 이미 쌓여 있다면(큐에 쌓인 메시지의 기준값은 최대 32개), 브로커는 그 구독자가 큐를 비울 시간을 준 뒤 일괄 발행에 대한 확인 응답을 보냅니다. 수신자 한 명만 대상으로, 라우팅 잠금을 잡지 않은 채 최대 25 ms 동안 기다립니다. 다른 발행자는 영향을 받지 않습니다. 연결이 끊겼거나 계속 읽지 않는 수신자가 발행자를 무기한 막을 수는 없습니다. 설정된 큐 제한과 초과 처리 정책은 계속 적용됩니다.

## Raft를 먼저 선택한 이유

복제 로그 인터페이스는 의도적으로 작게 유지합니다. 첫 구현은 운영 환경에서 쓰이는 리더 기반 Raft 구현인 `openraft`를 사용합니다. Cloudflare의 Meerkat에서 사용하는 QuePaxa는 리더 없이 진행할 수 있어 리더 선출로 인한 지연을 없앱니다. 이 차이는 광역 네트워크에서 중요합니다. 한 사이트에 노드 세 개가 있으면 Raft 장애 조치로 인한 중단이 클라이언트 자체 재연결 시간보다 짧으므로 Raft가 보수적인 기본값입니다. 브로커를 변경하지 않고 같은 인터페이스 뒤에서 QuePaxa 구현을 평가할 수 있습니다.
