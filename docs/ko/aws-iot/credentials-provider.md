# X.509 자격 증명 공급자

등록된 디바이스가 인증서를 임시 AWS 자격 증명으로 교환하게 하려면 X.509 자격 증명 공급자를 사용하세요. 전용 상호 TLS(mTLS) 리스너를 설정하고 디바이스가 수임할 수 있는 STS 역할을 허용 목록에 추가하세요.

## 역할 별칭 관리

역할 별칭은 로컬 IoT 메타데이터입니다. [AWS IoT HTTPS 엔드포인트](endpoint.md)의 서명된 제어 영역 API로 역할 별칭을 생성, 업데이트, 조회, 나열, 삭제하세요. 제어 영역 키에 필요한 권한 항목(grant)을 부여하세요. 정확한 `arn:aws:iot:REGION:ACCOUNT:rolealias/ALIAS`에는 `iot:CreateRoleAlias`, `iot:UpdateRoleAlias`, `iot:DescribeRoleAlias`, `iot:DeleteRoleAlias`가 필요하고, `"*"`에는 `iot:ListRoleAliases`가 필요합니다. 이 작업은 AWS를 호출하지 않습니다. 아웃바운드 바인딩이 없어도 별칭을 만들 수 있지만, 운영자가 정확한 별칭, IAM 역할 ARN, 세션 기간을 함께 허용 목록에 추가해야 디바이스가 별칭을 사용할 수 있습니다. 다른 별칭의 바인딩으로는 교환이 인가되지 않습니다.

별칭을 생성하거나 `roleArn`을 변경하려면 정확한 IAM 역할 ARN에 대한 별도의 `iam:PassRole` 권한 항목도 필요합니다. 세션 기간만 업데이트하는 작업은 역할을 전달하지 않습니다. `iot:` 권한 항목이나 STS 커넥터 바인딩으로 이 권한을 대신할 수 없습니다.

## mTLS 리스너 설정

교환을 활성화하려면 `iot.json`에 `credentials_provider`를 추가하세요. 별도의 포트를 사용하고, 외부에 알릴 호스트에 해당하는 인증서와 디바이스 인증서 검증 전용 CA 파일을 지정하세요. 리스너는 직접 mTLS 연결만 허용하며 인증서 또는 호스트 전달, SigV4, 호출자가 지정한 업스트림 대상을 받아들이지 않습니다. `SNI_ONLY` 모드로 등록된 디바이스는 TLS SNI에 엔드포인트의 DNS 이름을 보내야 합니다. 이러한 디바이스의 경우 `endpoint_address`에 IP 주소가 아닌 DNS 이름을 사용하세요.

[엔드포인트 설정](endpoint.md#로컬에서-실행해-보기)에 다음 객체를 합칩니다. 기존 HTTPS 설정은 유지하세요.

```json
{
  "credentials_provider": {
    "bind": "127.0.0.1:9444",
    "endpoint_address": "localhost:9444",
    "certfile": "credential-server.pem",
    "keyfile": "credential-server.key",
    "client_ca_file": "device-ca.pem",
    "sts": {
      "origin": "https://127.0.0.1:9445",
      "region": "us-east-1",
      "ca_file": "sts-fixture-ca.pem",
      "credentials": {
        "access_key_id_env": "MQX_STS_ACCESS_KEY_ID",
        "secret_access_key_env": "MQX_STS_SECRET_ACCESS_KEY"
      },
      "roles": [
        {
          "role_alias": "device-role",
          "role_arn": "arn:aws:iam::111111111111:role/MqxDevice",
          "durations_seconds": [900]
        }
      ]
    }
  }
}
```

이 예제는 루프백 STS 테스트 서버를 가리킵니다. 이 테스트 서버에는 가상의 원본 자격 증명을 사용하세요. AWS를 대상으로 운영할 때는 사용할 STS 엔드포인트의 고정 HTTPS 오리진과 서명 리전을 지정하세요. 시스템의 TLS 루트 인증서를 사용하려면 `ca_file`을 생략하고, 그렇지 않으면 해당 오리진 전용 신뢰 번들을 지정하세요. STS의 신뢰 구성을 디바이스 CA와 분리하세요. 원본 자격 증명은 지정된 환경 변수에서만 가져옵니다. 프로파일, 인스턴스 메타데이터 등 다른 AWS 자격 증명 탐색 방식은 사용하지 않습니다. 선택적 `session_token_env`로 원본 세션을 사용 설정할 수 있으며, 이 경우 허용되는 세션 기간은 최대 3,600초입니다. 원본 보안 주체에는 목록에 있는 역할에 대한 `sts:AssumeRole`만 허용하세요. 각 AWS 역할이 해당 원본 보안 주체를 신뢰하도록 설정하고 디바이스에 필요한 권한만 연결하세요. STS 키는 로컬 IoT 키가 아닙니다. 원본 자격 증명, 신뢰 구성 또는 허용 목록을 다시 읽으려면 재시작하세요.

## 자격 증명 요청

`iot:CredentialProvider` 유형으로 `DescribeEndpoint`를 호출한 다음, 등록된 디바이스 인증서와 개인 키를 사용해 TLS로 `GET /role-aliases/ALIAS/credentials`를 보내세요. 인증서는 요청 시점에 활성 상태이고 유효해야 합니다. 인증서에 연결된 정책이 정확한 로컬 역할 별칭 ARN에 대해 `iot:AssumeRoleWithCertificate`를 허용해야 합니다. `x-amzn-iot-thingname`을 보내는 경우 인증서가 해당 사물(Thing)에 연결되어 있어야 합니다. 해당 사물의 그룹이나 상위 그룹에 거부가 있으면 인증서의 허용보다 우선합니다. 그룹은 이 작업을 허용할 수 없습니다. 사물 헤더가 없으면 인증서 정책이 사물 컨텍스트 없이 요청을 허용해야 합니다. 인증서에 연결된 사물이 하나라면 그 사물에 대한 거부는 여전히 적용됩니다. 인증서에 사물이 여러 개 연결되어 있으면 그중 하나의 이름을 지정해야 합니다.

응답에는 STS가 반환한 자격 증명과 만료 시각만 포함됩니다. 응답은 캐시되거나 복제되지 않습니다. 교환이 성공하면 AWS 세션이 생성됩니다. 인증서를 비활성화하면 새 교환은 차단되지만 이미 발급된 세션은 취소되지 않습니다. 시간 초과만으로는 STS가 세션을 발급했는지 알 수 없습니다.

