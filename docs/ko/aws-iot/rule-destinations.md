# HTTP 규칙 대상

MQExtended는 HTTP URL 규칙 대상(destination)에 대해 AWS IoT 제어 영역 작업인 `CreateTopicRuleDestination`, `GetTopicRuleDestination`, `ListTopicRuleDestinations`, `UpdateTopicRuleDestination`, `DeleteTopicRuleDestination`, `ConfirmTopicRuleDestination`을 구현합니다. AWS SDK 또는 CLI에서 MQExtended HTTPS 제어 엔드포인트와 해당 **로컬** SigV4 자격 증명을 사용하세요. AWS 계정은 필요하지 않습니다. 이 API는 VPC, Kafka/EC2, InfluxDB 대상 설정을 지원하지 않습니다.

## 운영자 설정

기본적으로 확인을 위한 아웃바운드 요청은 활성화되어 있지 않습니다. 운영자가 소유한 HTTPS 확인 URL을 정확히 지정해 전용 IoT JSON 설정에 각각 추가하세요. HTTP 액션에는 별도로 정확한 `http` 커넥터 URL이 필요합니다. 확인 URL과 데이터 URL은 별개입니다. 브로커는 확인 요청을 전자에만 보내고 MQTT 규칙 출력은 후자에만 보냅니다.

```json
{
  "destinations": {
    "bindings": [
      {
        "confirmation_url": "https://hooks.example.test/telemetry",
        "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "ca_file": "hooks-ca.pem"
      }
    ]
  },
  "connectors": {
    "bindings": [
      {
        "service": "http",
        "url": "https://hooks.example.test/telemetry/measurements",
        "ca_file": "/etc/mqextended/hooks-ca.pem"
      }
    ]
  }
}
```

`certificate_sha256`에는 배포된 HTTPS **리프 인증서**의 SHA-256 지문을 지정하세요(콜론 없이 16진수 64자리). 지문은 인증서 DER 바이트의 해시입니다. 예를 들어 `openssl x509 -in leaf.pem -outform DER | openssl dgst -sha256`으로 구할 수 있습니다. 호스트 이름과 인증서 체인은 반드시 검증해야 하며, 고정한 지문은 확인 연결과 관리형 데이터 연결 모두에서 추가로 확인합니다. 대상의 선택적 `ca_file`은 IoT JSON 디렉터리 기준 상대 경로이며 확인 연결의 OS 신뢰 저장소를 대체합니다. 생략하면 시스템 신뢰 저장소를 사용합니다. 사설 CA를 쓰는 경우 별도의 HTTP 커넥터에도 해당 CA를 신뢰하도록 설정하세요. 요청을 처리하는 리더가 될 수 있는 모든 클러스터 멤버에 같은 바인딩을 설정하세요.

확인 URL에는 사용자 정보, 쿼리, 프래그먼트, 이스케이프된 경로 구분자, 점 하나나 두 개로만 이루어진 경로 세그먼트 또는 빈 경로 세그먼트를 넣을 수 없습니다. 관리형 범위는 서로 겹칠 수 없습니다. 데이터 URL은 확인 URL과 HTTPS 오리진이 같아야 하며, 경로 세그먼트 경계를 기준으로 확인 URL 경로의 범위 안에 있어야 합니다. 그 데이터 URL을 사용하는 규칙 액션에는 정확한 `confirmationUrl`을 넣어야 합니다. 직접 연결하는 커넥터 바인딩이 있더라도 `confirmationUrl`이 없는 HTTP 액션은 관리형 범위를 사용할 수 없습니다. 관리형 범위 밖의 HTTP 액션은 운영자가 승인한 별도의 커넥터 바인딩을 계속 사용합니다.

오프라인 테스트 서버를 사용하려면 대상 바인딩에 `connect_loopback`을 추가하고 `127.0.0.1:9443`처럼 포트가 0이 아닌 IPv4 루프백 소켓을 지정할 수 있습니다. 이 설정은 확인 연결의 소켓만 바꾸며 URL, SNI, 호스트 검증, 고정한 인증서 지문은 바꾸지 않습니다. 일반 확인 연결은 설정된 호스트 이름의 IPv4 주소를 사용합니다. 모든 인증서를 신뢰하는 설정, 실행 환경에서의 자격 증명 탐색, 프록시 또는 리디렉션 따라가기는 지원하지 않습니다.

## 확인과 활성화

1. `destinationConfiguration.httpUrlConfiguration.confirmationUrl`로 리소스를 생성하세요. 생성된 `ruledestination/http/...` ARN을 반환하며, 초기 SDK 상태는 `IN_PROGRESS`입니다.
2. 브로커는 AWS 문서에 나온 형식의 `POST {confirmationUrl}/?confirmationToken=...`을 보냅니다. `x-amz-rules-engine-message-type: DestinationConfirmation`, `x-amz-rules-engine-destination-arn`과 `arn`, `confirmationToken`, `enableUrl`, `messageType`이 들어 있는 JSON 본문을 포함합니다. 아웃바운드 요청의 시간 한도는 5초이고 응답 본문은 16 KiB로 제한됩니다. POST가 성공하는 것만으로는 대상이 확인되지 **않습니다**.
3. 엔드포인트에서 요청을 받는 쪽에서 수신한 토큰을 인증된 `ConfirmTopicRuleDestination` SDK 작업에 전달하세요. 예를 들어 로컬 자격 증명과 TLS 신뢰 설정을 사용해 `aws iot confirm-topic-rule-destination --confirmation-token "$token" --endpoint-url "$MQX_IOT_ENDPOINT"`를 실행하세요. `enableUrl`은 같은 경로를 가리키며, 서명되지 않은 브라우저 요청은 허용하지 않습니다. 콜백 액세스 로그, 셸 기록 또는 프로세스 텔레메트리에 토큰을 남기지 마세요. 브로커는 목록이나 리소스 응답에 토큰을 반환하지 않고, 커밋된 상태나 명령에도 평문으로 기록하지 않습니다.
4. 확인 시 토큰은 한 번만 사용되며 상태가 `DISABLED`로 바뀝니다. 전달을 시작하려면 `UpdateTopicRuleDestination`으로 상태를 `ENABLED`로 설정하세요. 상태를 `DISABLED`로 설정하면 전달을 중지하며, 같은 확인된 운영자 바인딩에 대해 `ENABLED`로 되돌릴 수 있습니다. 이전 활성화를 취소하고 새 확인 요청을 발행하려면 상태를 `IN_PROGRESS`로 설정하세요. 고정 지문, CA 또는 테스트 서버 주소를 변경하면 이렇게 다시 확인해야 합니다. URL을 변경하려면 다른 대상을 생성해야 합니다.

확인 요청은 5분 후에 만료됩니다. 커밋된 확인 요청의 POST가 완료되지 않으면 상태가 이유와 함께 `IN_PROGRESS`로 표시됩니다. 확인 없이 만료되면 조회 시 `ERROR`를 반환하며, 나중에 전달 확인 응답이 도착해도 상태나 마지막 업데이트 시각은 바뀌지 않습니다. `UpdateTopicRuleDestination`으로 상태를 `IN_PROGRESS`로 설정해 다시 요청하세요. 자동 재전송을 위해 평문을 보존하는 일은 없습니다. 생성 및 재확인 요청은 아웃바운드 전송 전에 커밋됩니다. POST가 실패하거나 중단되어도 대상이 삭제되지는 않습니다. 리스너는 토큰 다이제스트만 저장하며, 브로커가 커밋된 인덱스에서 정책을 다시 확인하기 전에 서명된 확인 요청을 정확한 로컬 리소스에 대응시킵니다. 생성과 목록 조회에는 각 액션의 명시적 권한 항목(grant)이 필요합니다. 개별 조회, 업데이트, 삭제, 확인은 정확한 로컬 대상 ARN에 대한 권한 항목도 받아들입니다.

요청을 처리하는 브로커 리더만 확인 요청을 보내거나 아웃박스에 쌓인 메시지를 전달할 수 있습니다. 비활성화, 재확인 요청, 삭제는 큐에 쌓인 관리형 액션을 무효화합니다. 이후 대상을 다시 활성화하거나 다시 생성해도 마찬가지입니다. 워커는 TLS 핸드셰이크 이후 HTTP 요청을 전송 계층에 넘기기 직전에 현재 커밋된 세대와 리더 리스를 다시 확인합니다. 이 경계에서 이미 허용된 요청은 전송 중(in-flight)일 수 있으며 회수할 수 없습니다. 이는 정확히 한 번 전달을 보장하지 않습니다.

참조: [AWS HTTP 액션 대상](https://docs.aws.amazon.com/iot/latest/developerguide/http-action-destination.html) 및 [AWS IoT 서비스 인가](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiot.html).
