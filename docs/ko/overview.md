# 개요

MQExtended는 현재 Mosquitto를 운영하고 있고 클라이언트는 변경할 수 없지만, 브로커가 단일 장애 지점이 되는 문제를 해결해야 하는 운영자를 위한 MQTT 브로커입니다.

## 대상 사용자

libmosquitto 기반 디바이스나 서비스를 운영하는 경우입니다. 프로토콜 버전(libmosquitto 1.x의 기본값은 MQTT 3.1), Keep Alive, clean session 플래그, 재연결 동작, 토픽이 어떻게 설정되어 있는지 알 수 없거나 변경할 수 없습니다. 네트워크는 이미 하나의 공개 주소로 들어오는 트래픽을 여러 머신에 분산합니다. 모든 머신이 어느 클라이언트의 연결이든 받아들이고, 머신 한 대에 장애가 나도 클러스터가 계속 작동해야 합니다.

## 보장하는 동작

- **클라이언트와의 통신 호환성.** MQTT 통신과 인증 동작의 기준은 Mosquitto 2.1.4이므로 클라이언트를 업데이트할 필요가 없습니다. 지원 범위와 의도적 차이는 [Mosquitto 호환성](reference/mosquitto-compatibility.md)에서 확인하세요.
- **클라이언트 변경 없는 마이그레이션.** 브로커 설정을 [MQExtended 브로커 설정](operate/configuration.md)의 JSON 형식으로 변환하고, 서비스가 그 파일로 `mqextended`를 시작하도록 변경하세요. 기존 비밀번호, ACL, Dynamic Security(동적 보안) 파일은 원래 형식 그대로 재사용하세요. MQExtended는 `mosquitto.db`를 가져온 뒤 자체 스냅샷을 별도로 씁니다. [Mosquitto에서 마이그레이션](install/migrate-from-mosquitto.md)을 참고하세요.
- **무인 운영.** Mosquitto는 기본 설정에서 운영자가 정리할 때까지 상태, 디스크 사용량 또는 로그가 늘어날 수 있습니다. MQExtended는 기본 설정에서 이를 제한합니다. 방치된 세션은 만료되고, 오프라인 큐에는 상한이 있으며, 손상된 상태는 따로 보관합니다. 각 노드는 자체 볼륨을 보호하고 로그 파일을 순환시킵니다. 클라이언트에는 오랫동안 접속하지 않았거나 처리할 메시지가 많이 쌓였을 때만 영향이 나타납니다. 변경할 수 있는 설정은 [기본값](reference/mosquitto-compatibility.md#기본값)을 참고하세요.
- **액티브-액티브 클러스터.** 어떤 클라이언트든 어느 노드에나 연결할 수 있습니다. 메시지는 모든 노드의 구독자에게 전달됩니다. 다른 노드에 다시 연결해도 세션이 이어집니다. 노드 세 개 중 하나를 잃어도 세션, 구독, retained 메시지, 큐에 쌓인 메시지는 손실되지 않습니다. [아키텍처](internals/architecture.md)를 참고하세요.
- **선택적 AWS IoT 인터페이스.** 전용 TLS 엔드포인트는 서명된 AWS SDK 요청과 등록된 MQTT 디바이스의 연결을 받습니다. [AWS IoT HTTPS 엔드포인트](aws-iot/endpoint.md)에서 로컬 상태, 허용 목록에 있는 외부 연동, 지원하지 않는 인터페이스를 구분해 설명합니다. 일반 Mosquitto 리스너는 IoT 권한을 상속하지 않습니다.

## 목표가 아닌 것

- 클러스터 운영을 쉽게 하려고 클라이언트 동작을 변경하는 것(리디렉션, MQTT 5 전용 기능 요구, 재연결 설정 강제).
- 부하 분산. 연결이 어느 노드에 도달할지는 클러스터 앞단의 네트워크가 결정합니다.
- 임의의 Mosquitto C 플러그인을 로드하는 것. MQExtended는 [일부 기본 및 서드파티 플러그인](reference/mosquitto-compatibility.md#플러그인)을 Rust로 구현하며, 공유 라이브러리를 실행하지 않습니다.

## 개발 방향

각 마일스톤은 단위 테스트, 동등성 표를 이용한 테스트, Mosquitto를 대상으로 하는 차등 테스트를 모두 통과하고 커밋하면 완료됩니다.

| 마일스톤 | 범위 | 완료 조건 |
| --- | --- | --- |
| M1 기반 | `mqx-topic`, `mqx-codec`, `mqx-auth` | MQExtended 크레이트가 Mosquitto의 토픽 단위 테스트, `mosquitto_passwd` 테스트 벡터, 실제 `mosquitto_pub` 세션을 모두 통과합니다. |
| M2 단일 노드 브로커 | 세션, QoS 0/1/2, retained 메시지, Will 메시지, Keep Alive, 세션 인계, 브로커 설정과 TCP 및 TLS를 지원하는 `mqx-server` | 실제 `mosquitto_pub`/`mosquitto_sub` 시나리오가 MQExtended와 Mosquitto에서 같은 결과를 냅니다. |
| M3 클러스터 | Raft로 복제하는 브로커 상태, 각 노드가 자체적으로 상태를 적용할 때 수행하는 전달, 노드 간 세션 인계, 노드 리스와 노드 손실 시의 Will 메시지, 복제하는 영속 인박스 | 클라이언트를 노드 세 개에 분산해도 37개 차등 시나리오의 결과가 Mosquitto와 바이트 단위로 일치합니다. 노드를 강제 종료해도 구독, retained 메시지, 큐에 쌓인 메시지가 유지됩니다. |
| M4 BifroMQ 동등성 | WebSocket, PROXY 프로토콜 및 Unix 소켓 리스너, MQTT 5, 노드 간 상호 TLS(mTLS), 빠른 발행 경로, 동적 멤버십, `$SYS` 트리와 Mosquitto의 HTTP API, 메트릭과 클러스터 상태, 브리지, 영속화와 `mosquitto.db` 가져오기, 내장 Dynamic Security, 프로세스 동작(systemd, 권한, 시그널) | 모든 기능이 차등 시나리오에서 Mosquitto와 일치합니다. 운영자는 Mosquitto와 같은 모니터링 기능에 더해 클러스터 상태도 확인할 수 있습니다. 운영 중인 Mosquitto 배포는 상태를 유지한 채 이전할 수 있습니다. |
