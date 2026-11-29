# AWS IoT 호환

MQExtended는 MQTT 리스너와 함께 일부 AWS IoT 제어 영역 및 데이터 영역 REST API를 제공할 수 있습니다. AWS IoT 클라이언트용 브로커를 운영한다면 이 문서를 사용하세요. 호환 계층은 기본적으로 꺼져 있으며 별도의 리스너를 사용합니다. 이 계층을 켜도 일반 MQTT, WebSocket, 브로커 진단 리스너의 인증은 바뀌지 않습니다. 이 계층은 특정 AWS 인터페이스의 로컬 구현이며 AWS 관리형 제어 영역이 아닙니다.

## 엔드포인트와 리스너

서명된 REST 호출을 위해 [AWS IoT HTTPS 엔드포인트](endpoint.md)를 설정하세요. [고객 관리형 도메인](domains.md)을 사용해 별도로 설치한 MQTT, WSS 또는 HTTPS 리스너를 자체 DNS 이름으로 활성화하세요. [SigV4 기반 MQTT over WebSocket](websocket-sigv4.md)을 인증하려면 전용 리스너를 설정하세요.

## ID와 등록

[인증 기관과 디바이스 등록](certificate-authorities.md)의 절차를 따르거나, 클레임 기반 등록에는 [Fleet Provisioning](fleet-provisioning.md)을 사용하세요. Fleet Provisioning에서는 필요에 따라 [플릿 CSR 서명용 인증서 공급자](certificate-provider.md)를 사용할 수 있습니다. Lambda 인증에는 [사용자 지정 권한 부여자](authorizers.md)를 사용하고, 디바이스 인증서를 임시 자격 증명으로 교환하려면 [X.509 자격 증명 공급자](credentials-provider.md)를 사용하세요.

## 인가

인증서 보안 주체와 사물 그룹을 인가하려면 [정책](policies.md)을 사용하세요.

## 메시징과 규칙

[규칙 SQL](rule-sql.md)로 메시지를 선택하고 결과의 구조를 정한 뒤, 결과를 전달할 [규칙 액션](rule-actions.md)과 확인된 웹훅을 위한 [HTTP 규칙 대상](rule-destinations.md)을 설정하세요. 등록된 클라이언트를 조회하거나 연결을 끊고, 구독 목록을 보거나 클라이언트에 직접 메시지를 보내려면 [MQTT 연결 관리](connections.md)를 사용하세요.

## 이벤트와 로깅

MQTT 알림을 받으려면 [레지스트리와 Jobs 이벤트](events.md) 또는 [MQTT 수명 주기 이벤트](lifecycle-events.md)를 구독하세요. 브로커 활동을 승인된 로그 스트림으로 보내려면 [CloudWatch Logs 전달](logging.md)을 설정하세요.

## 제한

AWS IoT API나 기능에 의존하기 전에 [호환성 한계](endpoint.md#호환성-한계)를 확인하세요.
