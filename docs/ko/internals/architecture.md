# 브로커 구조

[배포 방식](../overview.md)에 따라 상태를 기록하는 위치만 달라집니다. MQTT 패킷, 세션과 전달 규칙은 공통입니다. SQL 모드에서는 각 브로커가 클라이언트를 받고 같은 DB에 변경을 기록합니다. [저장과 복구](data-model.md)에서 저널 순서와 실제 테이블 반영 시점을 설명합니다.

## 요청 흐름

1. 서버가 연결 한도를 확인하고 리스너 설정에 따라 PROXY 헤더, TLS와 WebSocket 연결을 처리합니다. 코덱은 MQTT 패킷을 읽고 검증합니다.
2. CONNECT를 인증한 뒤 세션 소유권을 얻습니다. 같은 ID로 재접속하면 이전 연결의 세대로는 더 이상 세션을 변경할 수 없습니다.
3. 브로커는 발행 권한, 일치하는 구독, QoS와 전달 상태를 처리합니다. SQL에서는 커밋된 순서대로 명령을 적용합니다. [외부 ACL](../security/auth-plugins.md#클러스터에서)이 필요하면 각 노드에서 별도로 질의하지 않고 판정을 공유합니다.
4. 클라이언트가 연결된 노드가 패킷을 전송합니다. 소켓과 TLS 상태는 로컬에 남습니다. 재접속에 필요한 메시지와 진행 상태는 저장소에 남습니다.

## 워크스페이스 구성

| 위치 | 담당 기능 |
| --- | --- |
| [mqx-server](../../../crates/mqx-server/src/) | `mqextended` 실행 파일, 설정, 리스너, TLS, HTTP API와 프로세스 수명 주기 |
| [mqx-proxy](../../../crates/mqx-proxy/), [mqx-ws](../../../crates/mqx-ws/) | PROXY 프로토콜, WebSocket 연결과 프레임 |
| [mqx-codec](../../../crates/mqx-codec/), [mqx-topic](../../../crates/mqx-topic/) | MQTT 패킷 인코딩·디코딩, 토픽 검증과 필터 비교 |
| [mqx-auth](../../../crates/mqx-auth/), [mqx-extauth](../../../crates/mqx-extauth/) | 비밀번호, ACL과 외부 인증 |
| [mqx-broker](../../../crates/mqx-broker/src/) | MQTT 연결, 세션, 구독, 전달, Retained와 런타임 |
| [database.rs](../../../crates/mqx-broker/src/runtime/database.rs), [database/](../../../crates/mqx-broker/src/runtime/database/) | SQL 임대, 저널 기록·적용, DB 드라이버, 복구와 MQTT 테이블 반영 |
| [mqx-atrest](../../../crates/mqx-atrest/) | 단독 브로커 파일 암호화와 키 관리 |
| [mqx-bridge](../../../crates/mqx-bridge/) | 외부 MQTT 브로커 연결과 토픽 변환 |
| [mqx-iot](../../../crates/mqx-iot/) | AWS IoT 호환 API와 기기 상태 |
| [mqx-difftest](../../../crates/mqx-difftest/), [mqx-bench](../../../crates/mqx-bench/) | [Mosquitto 차등 테스트](../contributing/testing.md#차등-테스트), [부하 측정](../operate/performance.md) |

메모리 사용량을 계산할 때는 구독 인덱스, 활성 세션, 아직 DB 테이블에 반영되지 않은 데이터와 [필요할 때 읽는 본문](data-model.md#복구)을 구분하세요. SQL을 사용해도 모든 상태가 메모리 밖에 있는 것은 아닙니다.
