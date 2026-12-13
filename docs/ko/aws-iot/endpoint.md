# AWS IoT HTTPS 엔드포인트

이 문서를 따라 루프백에서 서명된 AWS IoT 제어 영역 및 데이터 영역 REST 요청을 시험하고, 배포에 사용할 별도의 HTTPS 리스너를 설정하세요.

디바이스 리스너, 등록, 규칙 및 기타 기능은 [AWS IoT 호환](README.md)에서 시작하세요.

## 로컬에서 실행해 보기

MQExtended를 실행하는 사용자로 셸을 여세요. 이 예제는 루프백과 가상의 AWS 자격 증명만 사용합니다. AWS 계정은 필요하지 않습니다.

다른 사용자가 접근할 수 없는 디렉터리에 유효 기간이 짧은 테스트용 CA와 서버 인증서를 만드세요.

```sh
umask 077
mkdir -p "$HOME/mqx-iot-local"
cd "$HOME/mqx-iot-local"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj '/CN=MQExtended test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
  -keyout server.key -out server.csr
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 7 -extfile server.ext -out server.pem
```

해당 디렉터리에 `iot.json`을 저장하세요.

```json
{
  "bind": "127.0.0.1:8843",
  "endpoint_address": "127.0.0.1:8843",
  "certfile": "server.pem",
  "keyfile": "server.key",
  "region": "us-east-1",
  "account": "123456789012",
  "credentials": [
    {
      "access_key": "MQXLOCALACCESS01",
      "secret_key": "mqx-local-only-private-0123456789abcd",
      "allow": [
        { "action": "iot:DescribeEndpoint", "resource": "*" },
        { "action": "iot:CreateThing", "resource": "*" },
        { "action": "iot:DescribeThing", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
        { "action": "iot:Publish", "resource": "arn:aws:iot:us-east-1:123456789012:topic/demo/events" }
      ]
    }
  ]
}
```

브로커의 주 설정 파일을 만들고 브로커를 시작하세요.

```sh
printf '{"standalone":true,"aws_iot_config":"%s/iot.json"}\n' "$PWD" > broker.json
mqextended -c broker.json
```

다른 셸에서 로컬 HTTPS 리스너를 대상으로 AWS CLI 명령을 실행하세요. 항상 엔드포인트 재정의 값과 CA 번들을 지정하고 TLS 검증을 끄지 마세요.

```sh
cd "$HOME/mqx-iot-local"
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
export AWS_ACCESS_KEY_ID=MQXLOCALACCESS01
export AWS_SECRET_ACCESS_KEY=mqx-local-only-private-0123456789abcd
export AWS_EC2_METADATA_DISABLED=true AWS_PAGER=''
aws_local() {
  aws --region us-east-1 --endpoint-url https://127.0.0.1:8843 \
    --ca-bundle "$PWD/ca.pem" "$@"
}
aws_local iot describe-endpoint --endpoint-type iot:Data-ATS
aws_local iot create-thing --thing-name demo
aws_local iot describe-thing --thing-name demo
aws_local iot describe-thing --thing-name other  # denied by the exact ARN grant
printf 'hello from HTTPS\n' > payload
aws_local iot-data publish --topic demo/events --payload fileb://payload
```

`describe-endpoint`는 `127.0.0.1:8843`을 반환합니다. `describe-thing`은 저장된 `demo` 사물(Thing)을 반환합니다. `publish`가 성공하면 별도의 출력은 없으며, 이미 `demo/events`를 구독한 MQTT 구독자가 페이로드를 받습니다. 단독 브로커를 재시작한 뒤에도 로컬 상태를 유지하려면 `"persistence": true` 설정을 `broker.json`에 추가하세요.

루프백 전용 [AWS SDK 스모크 테스트 스크립트](../../../scripts/test-iot-sdk.py)는 서명된 SDK 요청으로 같은 엔드포인트를 시험합니다. `boto3`와 `paho-mqtt` 2.x가 필요합니다.

## 배포용 설정

브로커의 주 설정 JSON에 `aws_iot_config`를 절대 경로로 지정하세요. 서버 `certfile`, `keyfile` 및 디바이스 CA의 상대 경로는 IoT JSON이 있는 디렉터리를 기준으로 해석합니다. `bind`에는 숫자 형식의 IPv4 주소 또는 대괄호로 묶은 IPv6 주소와 0이 아닌 포트를 지정합니다. `endpoint_address`에는 URL이 아니라 클라이언트가 서명에 사용하는 DNS 이름 또는 IP 주소를 지정하며, 기본 HTTPS 포트가 아닌 경우 포트도 포함합니다. 호스트는 서버 인증서와 일치해야 합니다. 제어 영역 호출인 `DescribeEndpoint`는 유형이 `iot:Data-ATS`, `iot:Data`, `iot:Jobs`이거나 생략되면 이 호스트 및 포트 정보를 반환합니다. `iot:CredentialProvider`의 경우 [X.509 자격 증명 공급자](credentials-provider.md)의 별도 mTLS 리스너가 설정되어 있을 때만 해당 리스너의 호스트 및 포트 정보를 반환합니다. 이 호출은 엔드포인트를 프로비저닝하지 않습니다.

엔드포인트는 HTTPS 포트 `443`을 명시했는지와 관계없이 서명된 호스트를 받아들입니다. 기본 포트가 아닌 경우 포트가 일치해야 합니다. 실제로 전송하는 `Host` 값에 서명하세요. 브로커는 서명을 확인할 때 이 값을 다시 쓰지 않습니다.

[SigV4 기반 MQTT over WebSocket](websocket-sigv4.md)은 이 REST 리스너가 아니라 전용 디바이스 리스너에 설정하세요.

인바운드 인증에는 기존 AWS 키 대신 전용 로컬 키를 사용하세요. IoT JSON과 개인 키는 운영자와 브로커 계정만 읽도록 합니다. 세션 토큰을 요구하려면 해당 키에 `"session_token": "..."`을 추가하고 클라이언트에서 `AWS_SESSION_TOKEN`을 지정합니다. 양쪽의 시간을 동기화하세요. 자격 증명·인증서·리스너 변경 시 재시작합니다. SIGHUP은 `iot.json`을 다시 읽지 않습니다. 모든 노드에서 계정과 리전을 맞추고 MQTT 리스너와 공유 DB도 보호하세요.

권한 항목(grant)에는 대소문자까지 정확히 일치하는 액션과 정확한 로컬 ARN을 지정합니다. ARN 대신 `"*"`를 지정하면 해당 **하나의** 액션에 대해 모든 리소스가 허용됩니다. ARN 안의 `*`는 패턴이 아니라 문자 그대로 해석합니다. 모델에 정의된 리소스가 없는 컬렉션 요청에는 `"resource": "*"`가 필요합니다. `AddThingToBillingGroup`, `RemoveThingFromBillingGroup`, 그리고 `billingGroupName`을 포함한 `CreateThing`은 사물과 결제 그룹 **양쪽**에 액션이 허용되어야 합니다. 사물에 대한 권한 항목만으로는 부족합니다. 로컬에서 관리하는 IoT 정책도 적용해야 하는 자격 증명에는 `policy_target`으로 정책이 연결된 로컬 인증서 또는 사물 그룹의 정확한 ARN을 지정하세요. 정적 권한 항목과 연결된 정책이 모두 요청을 허용해야 합니다. 정책 관리와 규칙 생성에는 각각 범위를 좁게 제한한 별도의 자격 증명을 사용하세요. 규칙은 호출자에게 직접 부여된 토픽 권한과 별개로 다른 MQTT 토픽을 읽고 결과를 발행할 수 있습니다.

생성할 때 태그를 지정하려면 별도의 `iot:TagResource` 권한 항목이 필요합니다. 예를 들어 한 키에 모든 규칙을 생성할 권한을 부여하되 초기 태그는 `arn:aws:iot:us-east-1:123456789012:rule/temperature`에만 연결할 수 있게 제한할 수 있습니다. `CreateTopicRule`의 헤더는 서명되며 URL 인코딩됩니다(`--tags 'site=test%20lab'`). 태그 없이 생성할 때는 해당 권한 항목이 필요하지 않습니다. 별도의 태그 호출에서는 서명된 요청에 명시된 ARN을 확인합니다.

결제 그룹은 로컬 레지스트리 레코드이며 AWS Cost Explorer 또는 결제 내보내기와는 별개입니다. `iot` SDK로 결제 그룹을 생성, 조회, 업데이트, 나열, 삭제하세요. 사물은 최대 하나의 결제 그룹에 속합니다. 그룹을 옮기려면 먼저 기존 그룹에서 제거한 뒤 새 그룹에 추가하세요. `DescribeThing`은 해당 사물의 `billingGroupName`을 반환하고, `ListThingsInBillingGroup`은 그룹의 멤버를 나열합니다. 결제 그룹은 MQTT 권한을 부여하지 않습니다.

디바이스 인증서를 발급하려면 선택 항목인 `"ca": {"certfile": "device-ca.pem", "keyfile": "device-ca.key"}`를 설정하세요. 이 서명자와 HTTPS 서버 키 쌍을 분리하세요. `CreateKeysAndCertificate`는 인증된 HTTPS를 통해 개인 키를 한 번만 반환하므로 응답을 안전하게 저장하세요. 생성된 개인 키는 브로커 상태에 포함되지 않습니다. 엔드포인트는 실행 중이거나 큐에 대기 중인 인증서 작업을 한 번에 최대 4개까지 허용합니다. 이를 초과하는 작업에는 HTTP 429를 반환합니다.

로컬 예제에서는 외부 호출이 없습니다. 서비스 어댑터, [규칙 액션](rule-actions.md)이나 [X.509 자격 증명 공급자](credentials-provider.md)를 실제 서비스에 연결하면 해당 권한과 요금이 적용됩니다.

## IoT Wireless 요청 전달

로컬 HTTPS 테스트 서버의 포트가 9446이라면 다음과 같이 설정합니다.

1. 인바운드 키의 `allow` 배열에 `{"action":"iotwireless:ListWirelessDevices","resource":"*"}`를 추가합니다.
2. 서버 CA를 `iot.json` 옆에 `wireless-fixture-ca.pem`으로 저장합니다. 서버 인증서가 `127.0.0.1`에 유효해야 합니다.
3. 다음 객체를 `iot.json`에 합칩니다. `operations`와 `account_grants` 모두 `iotwireless:`를 포함한 전체 액션 이름을 씁니다. 아래 자격 증명은 인바운드 키가 아니라 테스트 서버용입니다.

```json
{
  "providers": {
    "wireless": {
      "origin": "https://127.0.0.1:9446",
      "region": "us-east-1",
      "ca_file": "wireless-fixture-ca.pem",
      "credentials": {"access_key_id": "FIXTUREONLY", "secret_access_key": "fixture-only-not-an-aws-key"},
      "operations": ["iotwireless:ListWirelessDevices"],
      "account_grants": {"123456789012": ["iotwireless:ListWirelessDevices"]}
    }
  }
}
```

재시작 전에 `mqextended --test-config -c broker.json`을 실행하세요. 테스트 서버를 실행하고 `aws_local iotwireless list-wireless-devices`로 호출합니다. 브로커가 외부 서비스의 자격 증명을 직접 읽으므로 `iot.json`을 보호하세요.

Device Advisor라면 `device_advisor`와 `iotdeviceadvisor:` 액션으로 바꿉니다. 무선 네트워크나 인증 시험과 그 데이터는 연결한 서비스가 관리합니다.

## 호환성 한계

섀도 스토리지는 클래식 섀도, 이름이 지정된 섀도, 아직 만료되지 않은 삭제 표식을 합쳐 최대 65,536개 레코드를 보관합니다. 이 한도에 도달하면 자리가 날 때까지 새 섀도 생성 요청에 `ThrottlingException`을 반환합니다. 새 작업으로 인해 로컬 작업 또는 실행 할당량이 초과될 경우, 브로커는 먼저 대기 중인 실행이 하나도 없는 상태로 90일 이상 지난 작업을 실행 이력과 함께 정리합니다. 이때 삭제 이벤트는 발행하지 않습니다. 등록된 디바이스로의 전달과 보호된 AWS IoT 토픽에 대해서는 첫 바이트를 쓰기 전에 인가를 다시 확인합니다. 정체된 소켓에 다시 쓸 수 있게 된 경우에도 마찬가지입니다.

REST 리스너는 헤더 기반 SigV4를 사용하는 TLS상의 HTTP/1.1을 받아들입니다. 제어 영역 호출에는 서비스 `iot`, 네이티브 `iot-data` 호출에는 `iotdata`, Jobs(작업) 디바이스 REST 호출에는 `iot-jobs-data`를 사용하세요. REST 리스너는 사전 서명된 URL, SigV4a, 요청 압축, 스트리밍 SigV4 페이로드를 지원하지 않습니다. 본문 한도는 128 KiB이며, 잘못되거나 모호한 URI 인코딩과 중복된 네이티브 IoT 쿼리 키는 거부합니다. 토픽 이름에는 SDK의 URI 인코딩을 사용하세요. 이름에 슬래시가 포함된 경우도 마찬가지입니다. 제출한 작업이 시간 초과되면 다시 시도하기 전에 상태를 조회하세요. 응답 없이 작업이 커밋되었을 수 있습니다.

구현된 API 작업만 받아들입니다. 이 엔드포인트는 AWS IAM이나 범용 AWS 엔드포인트가 아닙니다. 여기에서 인증서를 등록하거나 IoT 정책을 연결하는 것만으로는 일반 MQTT 또는 WebSocket 리스너에 연결할 권한이 생기지 않습니다.

botocore 1.44.13을 기준으로 네이티브 라우터는 `iot` 작업 **272개 중 136개**, `iot-data` 작업 **11개 중 11개**, `iot-jobs-data` 작업 **5개 중 4개**의 HTTP 메서드, 경로, 작업 및 서명 서비스를 일치시킵니다. 일치하지 않는 Jobs Data 작업은 `StartCommandExecution`입니다. 이 수치는 라우트 개수이며 종단 간 호환성 비율이 아닙니다. 라우트가 일치해도 지원하지 않는 필드는 거부할 수 있습니다. `iot` 작업의 전체 개수에는 Device Management와 Device Defender가 포함됩니다. 엔드포인트는 결제 그룹 멤버십과 [JITP](certificate-authorities.md#자동-프로비저닝-jitp)를 지원하지만, IoT 제어 영역을 통한 계정 간 인증서 소유권 이전이나 스토리지 암호화 키 변경은 지원하지 않습니다.

단독 파일 저장은 `iot.json`이 아닌 브로커 JSON에 [KMS 암호화](../operate/storage-encryption.md)를 설정합니다. SQL은 DB 서비스에서 암호화합니다.

서비스 범위는 [AWS IoT Core 가이드](https://docs.aws.amazon.com/iot/latest/developerguide/what-is-aws-iot.html), 요청 형식은 [IoT API 참조](https://docs.aws.amazon.com/iot/latest/apireference/Welcome.html), 액션과 리소스의 조합은 [서비스 인가 참조](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iot.html)를 확인하세요. `iot` SDK에는 다른 제품의 API도 포함됩니다. 이 엔드포인트는 Device Defender 감사, 플릿 인덱싱, 소프트웨어 패키지 카탈로그 및 OTA 관리를 제공하지 않습니다. 또한 AWS 계정, ACM 인증서, VPC 인터페이스 또는 DNS도 관리하지 않습니다. 호환되는 작업은 SDK에서 동작하고 문서에 명시된 로컬 제한을 적용해야 합니다. 메서드나 토픽 이름이 일치하는 것만으로는 호환성이 성립하지 않습니다.
