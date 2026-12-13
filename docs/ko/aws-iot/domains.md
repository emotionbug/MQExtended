# 고객 관리형 도메인

도메인 구성은 운영자가 설치한 TLS 리스너를 활성화합니다. AWS IoT 제어 API는 소켓을 할당하거나 DNS 레코드를 게시하거나 ACM을 호출하거나 인증서를 발급받지 않습니다. 도메인마다 전용 소켓을 구성하고 DNS가 해당 리스너를 가리키도록 하세요. 테스트할 때는 로컬 hosts 파일에 항목을 추가해도 됩니다. `DescribeEndpoint`가 반환하는 일반 엔드포인트는 바뀌지 않습니다.

## 리스너 설치

각 바인딩에는 `configuration_name` 하나, 정확한 DNS 호스트 이름, ACM 형식의 로컬 서버 인증서 ARN을 지정합니다. ARN은 운영자가 인증서 및 키 파일에 붙이는 레이블입니다. MQExtended는 이 ARN을 AWS에서 조회하지 않습니다. 설치하는 리프 인증서는 현재 유효해야 하고 확장 키 용도에 `serverAuth`가 있어야 하며 SAN이 해당 호스트 이름과 일치해야 합니다. 클라이언트가 신뢰하는 인증서를 사용하세요. 도메인에 서비스를 제공하는 모든 노드에는 동등한 바인딩과 TLS 자료가 필요합니다.

### HTTPS

SigV4를 사용하는 HTTPS의 경우 `iot.json`에 `https_domains`를 추가하세요. 이는 IoT Data API(`iotdata`)용 추가 TCP 소켓이며, 제어 플레인, 자격 증명 공급자, 사용자 지정 권한 부여자(custom authorizer)용 엔드포인트가 아닙니다. 상대 경로는 `iot.json`을 기준으로 해석합니다.

```json
{
  "https_domains": [
    {
      "configuration_name": "data",
      "bind": "127.0.0.1:9443",
      "authority": "data.example.test:9443",
      "server_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/data-cert",
      "certfile": "data.pem",
      "keyfile": "data.key"
    }
  ]
}
```

### MQTT와 WebSocket

[전용 WSS 리스너](websocket-sigv4.md)에 다음 항목을 추가하세요. `iot.json`이 아닌 **브로커 JSON**입니다. `aws_iot_websocket`의 호스트 이름이 `domain_name`과 같아야 합니다. 기본 포트가 아니면 서명할 호스트에 포트를 넣되 `domain_name`에는 넣지 않습니다.

X.509 MQTT는 `require_certificate: true`와 `aws_iot_certificate: true`인 TCP MQTT 리스너에 같은 항목을 추가합니다. 디바이스 CA와 등록된 디바이스 인증서를 사용하세요. 이 도메인에는 초기 등록용 인증서로 접속할 수 없습니다.

```json
{
  "tls_version": "tlsv1.3",
  "aws_iot_domain": {
    "configuration_name": "devices",
    "domain_name": "devices.example.test",
    "server_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/devices-cert"
  }
}
```

지원되는 AWS TLS 정책은 `IoTSecurityPolicy_TLS13_1_3_2022_10`(TLS 1.3만 해당)입니다. MQTT와 WSS 바인딩에 `tls_version`을 명시적으로 지정하고 암호 제품군을 재정의하지 마세요. 로컬 바인딩에 `security_policy`를 포함한다면 이 프로필을 지정해야 합니다. TLS와 각 애플리케이션의 인증이 모두 필요합니다. 도메인 ARN이나 ENABLED 상태는 발행, 구독 등 디바이스 권한을 부여하지 않습니다.

## 활성화와 관리

기존 HTTPS 엔드포인트로 서명된 제어 요청을 보내세요. 예시의 `data` 바인딩을 사용하려면 [로컬에서 실행해 보기](endpoint.md#로컬에서-실행해-보기)에 따라 CLI를 설정하고 다음을 실행하세요.

```sh
aws_local iot create-domain-configuration \
  --domain-configuration-name data \
  --domain-name data.example.test \
  --server-certificate-arns arn:aws:acm:us-east-1:123456789012:certificate/data-cert \
  --service-type DATA \
  --application-protocol HTTPS \
  --authentication-type AWS_SIGV4 \
  --tls-config securityPolicy=IoTSecurityPolicy_TLS13_1_3_2022_10
aws_local iot describe-domain-configuration --domain-configuration-name data
aws_local iot list-domain-configurations --service-type DATA
aws_local iot update-domain-configuration --domain-configuration-name data \
  --domain-configuration-status DISABLED
aws_local iot delete-domain-configuration --domain-configuration-name data
```

WSS에는 `MQTT_WSS` / `AWS_SIGV4`를, 순수 MQTT에는 `SECURE_MQTT` / `AWS_X509`를 사용하세요. 생성하려면 설치된 바인딩이 정확히 일치해야 하며, 업데이트로 설치된 리스너와 다른 설정을 활성화할 수 없습니다. 지원하지 않는 서비스 유형, 다중화된 프로토콜이나 기본 프로토콜, 사용자 지정 권한 부여자 설정, 인증서 소유권 검증, OCSP, 다른 TLS 프로필은 거부됩니다. 엔드포인트는 최대 256개의 도메인 구성을 저장합니다. 목록 조회에서는 구성 이름순으로 정렬하며 `pageSize`와 `marker`로 페이지를 나눕니다.

제어 키에는 필요한 `iot:CreateDomainConfiguration`, `iot:DescribeDomainConfiguration`, `iot:UpdateDomainConfiguration`, `iot:DeleteDomainConfiguration`, `iot:ListDomainConfigurations` 액션만 부여하세요. 목록 조회는 `"resource": "*"`를 사용하고, 이름을 지정하는 오퍼레이션은 반환된 ARN `arn:aws:iot:REGION:ACCOUNT:domainconfiguration/NAME/ID`를 사용합니다. `ID`는 리전, 계정, 이름을 UTF-8로 인코딩하고 각 값 끝에 NUL 바이트를 붙인 뒤 순서대로 연결해 SHA-256을 계산해 얻은 소문자 16진수의 처음 16자리입니다. 이 고정 로컬 ID를 사용하면 생성 전에 정확한 리소스에 권한을 부여할 수 있습니다. 생성 시 초기 태그 지정과 이후 `TagResource`, `UntagResource`, `ListTagsForResource`는 같은 도메인 ARN을 사용하며 각각 별도의 권한 항목(grant)이 필요합니다.

디바이스는 바인딩된 호스트 이름을 TLS SNI로 보내야 합니다. HTTP와 WSS는 서명에 사용하도록 설정된 호스트와 포트도 변경하지 않고 보내야 합니다. 생성하지 않았거나 비활성화했거나 삭제한 도메인은 새 TLS 연결을 거부합니다. 예약된 호스트 이름으로 연결에 실패해도 다른 포트의 IoT 리스너로 전환하지 않습니다. 도메인을 비활성화해도 디바이스 인증서를 취소하거나 기존 MQTT 연결을 종료하거나 별개의 엔드포인트를 비활성화하지 않습니다. 일반 Mosquitto 리스너는 별개로 유지됩니다.

바인딩을 바꾸려면 브로커를 재시작해야 합니다. MQTT/WSS TLS 파일을 교체할 때는 리스너의 일반 인증서 다시 로드 절차를 사용하세요. 교체 인증서는 동일한 호스트 이름과 TLS 역할을 지원해야 합니다. `iot.json`의 HTTPS 도메인 TLS 파일을 다시 로드하려면 재시작하세요. 루프백 테스트 환경에는 AWS 요청이나 공개 DNS 변경이 필요하지 않습니다.
