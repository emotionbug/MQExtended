# AWS IoT 호환 기능

기기나 SDK가 AWS IoT API를 사용하는 경우에만 켜세요. 브로커에서 IAM 역할로 Amazon RDS에 접속하려면 [DB 인증](../operate/cluster.md#aws)을, 일반 MQTT 클라이언트는 [접근 제어](../operate/configuration.md#클라이언트-접근-제어)를 참고하세요.

## HTTPS 엔드포인트부터 시작하기

[로컬 예제](endpoint.md#로컬에서-실행해-보기)의 테스트 키와 로컬 CA로 MQExtended에 서명한 요청을 보냅니다. AWS 서비스 주소가 아닌 브로커의 엔드포인트 URL을 사용합니다. 이전하기 전에 [지원 범위](endpoint.md#호환성-한계)를 확인하세요.

HTTPS 엔드포인트와 기기 리스너는 일반 MQTT 및 진단 리스너와 별개입니다. 사물, 인증서, 정책, 섀도, Jobs와 규칙은 브로커에 설정한 저장소를 사용합니다. 로컬 예제에는 AWS 계정이 필요 없습니다. Lambda, STS, CloudWatch 등 외부 연동을 설정하면 실제 서비스에 접속할 수 있습니다.

## 연결과 권한

| 작업 | 문서 |
| --- | --- |
| 서명 API, 계정과 리전 설정 | [HTTPS 엔드포인트](endpoint.md) |
| 허용할 액션과 리소스 선택 | [정책](policies.md) |
| 자체 DNS 이름 사용 | [고객 관리형 도메인](domains.md) |
| WebSocket 연결 인증 | [SigV4 WebSocket](websocket-sigv4.md) |
| Lambda 콜백으로 인증 | [사용자 지정 권한 부여자](authorizers.md) |
| 인증서를 임시 자격 증명으로 교환 | [X.509 자격 증명 공급자](credentials-provider.md) |

## 인증서 등록

- [인증 기관](certificate-authorities.md): CA나 기기를 등록하거나 첫 접속 때 인증서를 등록합니다.
- [Fleet Provisioning](fleet-provisioning.md): 클레임 인증서와 프로비저닝 템플릿을 사용합니다.
- [인증서 공급자](certificate-provider.md): 자체 Lambda 함수로 발급 요청에 서명합니다.

## 메시지 처리와 기기 운영

- [규칙 SQL](rule-sql.md)로 데이터를 고르고 [규칙 액션](rule-actions.md)으로 전송합니다. 웹훅은 활성화하기 전에 [HTTP 대상을 확인](rule-destinations.md)하세요.
- [연결 관리](connections.md)로 구독을 확인하거나 기기의 연결을 끊고 직접 메시지를 보냅니다.
- [수명 주기 이벤트](lifecycle-events.md)로 연결과 구독을, [레지스트리와 Jobs 이벤트](events.md)로 리소스와 작업 변경을 확인합니다.
- [CloudWatch Logs 전달](logging.md)로 선택한 로그를 기존 스트림에 보냅니다.
