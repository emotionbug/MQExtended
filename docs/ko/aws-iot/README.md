# AWS IoT 호환

MQExtended는 AWS IoT API의 일부를 직접 처리할 수 있습니다. 그러면 AWS IoT SDK, AWS CLI, AWS IoT용으로 만든 기기가 AWS IoT Core 대신 여러분의 브로커와 통신합니다. 사물(Thing), 인증서, 정책, 섀도, Jobs, 규칙은 브로커 자체 데이터에 저장합니다. AWS 서비스와의 연결을 직접 설정하지 않는 한 AWS로 나가는 것은 없습니다.

이 기능은 기본으로 꺼져 있습니다. 전용 리스너를 쓰며, 켜더라도 일반 MQTT, WebSocket, 진단용 리스너의 로그인 확인 방식은 바뀌지 않습니다. AWS IoT 전체가 아니라 일부 인터페이스만 지원하므로, 어떤 API에 의존하기 전에 [제한](endpoint.md#호환성-한계)을 확인하세요.

## 어디서 시작하나요

먼저 [AWS IoT HTTPS 엔드포인트](endpoint.md)를 설정하세요. 서명된 API 호출을 받는 곳이고, 다른 문서들은 이 엔드포인트를 바탕으로 합니다.

## 하려는 일로 찾기

| 하고 싶은 일 | 읽을 문서 |
| --- | --- |
| 서명된 AWS API 호출 받기 | [AWS IoT HTTPS 엔드포인트](endpoint.md) |
| 내 도메인 이름으로 기기 받기 | [고객 관리형 도메인](domains.md) |
| SigV4를 쓰는 WebSocket으로 기기 접속시키기 | [SigV4 기반 MQTT over WebSocket](websocket-sigv4.md) |
| 내 CA를 등록하고 기기 인증서 등록하기 | [인증 기관과 디바이스 등록](certificate-authorities.md) |
| 클레임 인증서로 기기 등록하기 | [Fleet Provisioning](fleet-provisioning.md) |
| 내 Lambda 함수로 플릿 CSR 서명하기 | [플릿 CSR 서명용 인증서 공급자](certificate-provider.md) |
| Lambda 함수로 기기 인증하기 | [사용자 지정 권한 부여자](authorizers.md) |
| 기기에 임시 AWS 자격 증명 주기 | [X.509 자격 증명 공급자](credentials-provider.md) |
| 기기가 할 수 있는 일 정하기 | [정책](policies.md) |
| 규칙에서 메시지를 고르고 모양 바꾸기 | [규칙 SQL](rule-sql.md) |
| 규칙 결과를 AWS 서비스나 웹훅으로 보내기 | [규칙 액션](rule-actions.md) |
| 웹훅으로 보내기 전에 확인 절차 거치기 | [HTTP 규칙 대상](rule-destinations.md) |
| 기기를 조회하거나 끊기, 기기 하나에 직접 메시지 보내기 | [MQTT 연결 관리](connections.md) |
| 레지스트리와 Jobs의 변경 알림 받기 | [레지스트리와 Jobs 이벤트](events.md) |
| 기기의 접속과 구독 알림 받기 | [MQTT 수명 주기 이벤트](lifecycle-events.md) |
| 브로커 로그를 CloudWatch Logs로 보내기 | [CloudWatch Logs 전달](logging.md) |
