# 인증 기관과 디바이스 등록

MQExtended의 [AWS IoT HTTPS 엔드포인트](endpoint.md)는 서명된 요청을 받아 인증 기관(CA)과 클라이언트 인증서 등록 정보를 설정된 리전 및 계정에 저장합니다. 이 정보는 로컬 레코드이며, AWS에서 발급한 인증서나 AWS 계정의 변경 사항이 아닙니다. 인증서 ID는 X.509 DER의 소문자 SHA-256 지문입니다. CA ARN은 `cacert/ID`, 클라이언트 인증서 ARN은 `cert/ID`를 사용합니다.

등록은 TLS 신뢰를 **설정하지 않습니다**. 운영자는 MQTT 리스너(`aws_iot_certificate`, `require_certificate`, `cafile`) 또는 상호 TLS(mTLS) 자격 증명 엔드포인트가 디바이스의 인증서 체인을 신뢰하도록 별도로 구성해야 합니다. 브로커는 인증된 리프 인증서가 등록되어 있고 `ACTIVE` 상태이며 현재 유효한지 확인한 뒤, 디바이스에 연결된 정책으로 MQTT를 인가합니다. CA 등록 정보는 디바이스 보안 주체가 될 수 없으며 신뢰 번들을 변경하지도 못합니다. 로컬에서 CSR로 인증서를 발급하거나 키 쌍을 발급할 때 쓰는 선택 사항인 `ca` 키 쌍도 별개입니다. API는 CA 개인 키를 받지 않습니다.

## CA 등록

다음 예제는 [로컬에서 실행해 보기](endpoint.md#로컬에서-실행해-보기)의 `aws_local`을 사용합니다. 명시적인 로컬 엔드포인트 재정의와 HTTPS 검증은 유지하세요. 필요에 따라 로컬 자격 증명에 정확한 액션을 지정한 권한 항목(grant)을 추가하세요. `GetRegistrationCode`, `DeleteRegistrationCode`, `RegisterCACertificate`, `RegisterCertificate`, `ListCACertificates`, `ListCertificatesByCA`는 `*` 리소스를 사용합니다. `DescribeCACertificate`, `UpdateCACertificate`, `DeleteCACertificate`는 정확한 CA ARN을 대상으로 삼습니다. 등록할 때 태그를 지정하려면 `iot:TagResource` 권한도 필요합니다. 서버 시계를 동기화하세요.

다음 중 한 모드를 선택하세요.

- **`SNI_ONLY`**는 서명 키를 보유하고 있음을 증명하지 않고 CA를 등록합니다. `verificationCertificate`를 보내지 마세요. 이 CA로 등록한 클라이언트 인증서와 CA 없이 등록한 클라이언트 인증서는 모두 `SNI_ONLY`를 상속합니다. 클라이언트가 TLS SNI를 보내도록 DNS 엔드포인트 이름을 사용하세요. MQTT 리스너는 자체 TLS 세션에서 SNI를 받지 못하면 해당 인증서를 거부합니다. IoT TLS 도메인이 설정되어 있다면 클라이언트가 보내는 SNI가 그 도메인과 일치해야 합니다. mTLS 자격 증명 엔드포인트는 안내된 DNS 호스트 이름을 SNI로 요구합니다. 전달된 헤더는 인정되지 않습니다.
- **`DEFAULT`**(기본값)는 등록하는 CA가 직접 서명한 현재 유효한 검증 인증서를 요구합니다. 인증서 주체에는 Common Name이 정확히 하나 있어야 하며 값은 로컬 등록 코드여야 합니다. 코드는 `DeleteRegistrationCode`를 호출할 때까지 유지됩니다. 코드를 삭제하면 그 코드에 기반한 증명은 무효화되지만 기존 등록 정보는 바뀌지 않습니다. CA 키를 보관하는 곳에서 증명용 인증서를 생성하고 서명하세요. 공개 CA 인증서와 공개 검증 인증서만 제출하세요.

`SNI_ONLY`의 경우 다음을 실행하세요.

```sh
ca_id=$(aws_local iot register-ca-certificate --ca-certificate file://device-ca.pem \
  --certificate-mode SNI_ONLY --set-as-active --query certificateId --output text)
```

`DEFAULT`의 경우 운영자의 CA 키에 접근할 수 있는 비공개 작업 디렉터리에서 다음을 실행하세요.

```sh
umask 077
code=$(aws_local iot get-registration-code --query registrationCode --output text)
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$code" \
  -keyout verify.key -out verify.csr
openssl x509 -req -in verify.csr -CA device-ca.pem -CAkey device-ca.key \
  -CAcreateserial -days 1 -sha256 -out verify.pem
ca_id=$(aws_local iot register-ca-certificate --ca-certificate file://device-ca.pem \
  --verification-certificate file://verify.pem --set-as-active --query certificateId --output text)
```

CA 인증서는 유효 기간 안에 있어야 하고 CA임이 명시되어 있어야 합니다. 키 용도를 선언했다면 `keyCertSign`을 포함해야 합니다. 등록하는 발급자 키와 디바이스 키는 RSA(최소 2048비트) 또는 NIST P-256, P-384, P-521이어야 합니다. 인증서 서명에는 SHA-256, SHA-384, SHA-512를 사용하세요. 필드마다 PEM 인증서를 하나만 제공하세요. 검증 인증서는 유효 기간이 짧아도 되며 TLS 클라이언트 EKU를 포함하지 않아도 됩니다. 중간 인증 기관이 디바이스 인증서나 검증용 인증서에 직접 서명했다면 엔드포인트는 이를 등록 발급자로 허용합니다. 그래도 TLS 리스너는 운영자가 신뢰하도록 설정한 자체 체인을 검증합니다.

## 클라이언트 등록 및 관리

CA를 활성화하지 않으면 기본값은 `INACTIVE`입니다. CA가 활성 상태이면 해당 CA가 직접 서명한 인증서를 사용하는 클라이언트를 등록하세요.

```sh
aws_local iot register-certificate --certificate-pem file://sensor.pem \
  --ca-certificate-pem file://device-ca.pem --status ACTIVE
aws_local iot list-certificates-by-ca --ca-certificate-id "$ca_id"
aws_local iot describe-ca-certificate --certificate-id "$ca_id"
```

`--ca-certificate-pem`을 생략하면 레지스트리는 발급자 주체를 기준으로 발급자를 찾고, 등록된 CA 후보의 키로 리프 인증서를 검증합니다. 둘 이상의 등록 CA가 리프 인증서를 검증할 수 있으면 정확한 발급자 PEM을 제공하세요. 이 힌트로 등록되지 않은 CA를 추가하거나 체인, 시간, 키 용도 또는 상태 검사를 우회할 수는 없습니다.

CA를 비활성화하면 해당 CA를 통한 신규 클라이언트 등록이 차단됩니다. 이미 등록된 클라이언트는 비활성화하거나 폐기하지 않습니다. CA가 침해되었다면 영향을 받은 클라이언트 인증서를 폐기하고, 해당하는 경우 운영자의 TLS 번들에서 해당 CA를 제거하세요. CA는 비활성 상태에서 관련 클라이언트 레코드를 모두 삭제한 뒤에만 삭제할 수 있습니다. `TagResource`, `UntagResource`, `ListTagsForResource`는 정확한 로컬 CA 및 클라이언트 ARN을 대상으로 동작합니다. 태그는 권한을 부여하거나 인증서 ID를 변경하지 않습니다.

레지스트리는 CA 인증서 최대 1,024개와 디바이스 인증서 레코드 최대 65,536개를 저장합니다. 등록된 디바이스 인증서 PEM에는 총 128 MiB의 한도가 적용됩니다. 폐기된 인증서를 삭제하면 해당 인증서의 자체 만료 시점까지 같은 인증서를 다시 등록하지 못하도록 하는 폐기 레코드가 남습니다. 이 레코드는 디바이스 인증서 할당량에 포함되지 않습니다.

## 적시 등록

적시 등록(JITR)과 적시 프로비저닝(JITP)은 기본적으로 꺼져 있습니다. 등록 리스너를 제공하는 모든 브로커 노드에서 전용 디바이스 CA 하나를 소문자 SHA-256 DER 지문으로 고정하세요. `cafile`에는 정확히 그 인증서만 포함되어야 합니다. 중간 인증 기관은 리프 인증서에 직접 서명하고 신뢰 앵커로 명시적으로 설치한 경우에만 지원됩니다. `aws_iot_certificate`, `require_certificate`, 클라이언트 인증서 유효 기간 검사, SNI로 보낼 정확한 DNS 이름과 일치하는 서버 인증서를 갖춘 TCP 리스너를 사용하세요. 예를 들어 다음 리스너를 `listeners`에 추가하세요.

```json
{
  "host": "127.0.0.1",
  "port": 8883,
  "certfile": "server.pem",
  "keyfile": "server.key",
  "cafile": "device-ca.pem",
  "require_certificate": true,
  "aws_iot_certificate": true,
  "aws_iot_jitr": {
    "sni": "localhost",
    "ca_certificate_id": "<64 lowercase hexadecimal characters>"
  }
}
```

[고객 관리형 도메인](domains.md)을 바인딩하는 경우 DNS 이름이 같고 도메인 구성이 활성화되어 있어야 합니다. 로컬 리스너 바인딩을 변경하려면 재시작하세요. 일반 MQTT 리스너, WebSocket, 자격 증명 공급자 HTTPS 엔드포인트, PROXY ID 및 플릿 클레임 리스너에서는 첫 연결 시 인증서를 등록할 수 없습니다.

로컬 계정과 리전에서 **동일한** CA를 별도로 활성화하고 자동 등록을 명시적으로 켜세요.

```sh
aws_local iot update-ca-certificate --certificate-id "$ca_id" \
  --new-status ACTIVE --new-auto-registration-status ENABLE
```

CA 등록 시 `--allow-auto-registration`을 지정할 수도 있습니다. 플래그를 생략하면 `DISABLE`입니다. 연결된 템플릿을 제거하거나 기존 디바이스를 비활성화하지 않고 신규 등록만 중지하려면 `--new-auto-registration-status DISABLE`을 사용하세요. 위에서 설명한 각 CA 모드의 증명 요구 사항은 그대로 적용됩니다. 리스너는 **두 모드 모두**에서 정확한 SNI를 요구합니다. 리프 인증서만 보내거나 정확히 일치하는 고정 발급자 인증서를 함께 보내세요. 전체 TLS 핸드셰이크에서 디바이스가 키를 보유하고 있는지와 인증서의 신뢰 여부를 검증해야 합니다. 리프 인증서는 유효해야 하며 등록한 바로 그 발급자가 직접 서명한 것이어야 합니다.

### 수동 등록 (JITR)

자격 요건을 충족하는 미등록 디바이스의 연결이 처음 검증되면, `PENDING_ACTIVATION` 레코드를 커밋한 뒤 MQTT 세션을 시작하지 않고 연결을 닫습니다. 신규 등록이 커밋되면 `$aws/events/certificates/registered/<caCertificateId>`에서 QoS 1 JSON 이벤트 하나를 retained 메시지가 아닌 형태로 발행합니다. 이벤트에는 `certificateId`, `caCertificateId`, `certificateStatus`, `awsAccountId`, `timestamp`(Unix 밀리초), `certificateRegistrationTimestamp`(같은 값을 문자열로 표시)가 포함됩니다. 대기 중인 인증서로 다시 연결해도 새 이벤트가 발생하지 않습니다. 구독하지 않았다면 `ListCertificatesByCA`로 레코드를 확인하세요. 이 이벤트는 [레지스트리와 Jobs 이벤트](events.md)의 구성과 독립적입니다. 필터의 `iot:Subscribe` 권한과 토픽의 `iot:Receive` 권한이 있는 등록 클라이언트만 받을 수 있으며, MQTT 클라이언트나 HTTPS Publish로는 이 이벤트를 삽입할 수 없습니다. 규칙은 이벤트 필드를 사용할 수 있지만, 이 시점에는 아직 MQTT 클라이언트 ID가 없습니다.

제시된 인증서를 검토하고 부여하려는 정책만 적용하세요. 예를 들면 다음과 같습니다.

```sh
aws_local iot attach-policy --policy-name device-connect \
  --target "arn:aws:iot:$AWS_REGION:$ACCOUNT:cert/$certificate_id"
aws_local iot update-certificate --certificate-id "$certificate_id" --new-status ACTIVE
```

그다음 mTLS로 다시 연결하세요. 정책을 연결하는 것만으로는 인증서가 활성화되지 않습니다. 활성 인증서도 해당 MQTT 클라이언트 ID에 `iot:Connect`를 허용하는 정책이 있어야 합니다. 원하지 않는 등록은 인증서를 폐기하여 거부하세요. 폐기되지 않은 레코드를 삭제해도 같은 인증서가 다시 등록되는 것을 영구히 차단하지는 않습니다.

CA마다 대기 중인 JITR 레코드를 최대 64개 둘 수 있습니다. 레코드가 대기 상태를 벗어나면 자리가 비게 됩니다. 두 등록 모드 모두 리프 인증서 후보의 DER 크기는 최대 4 KiB입니다. 새 시도는 리스너당 100 ms에 한 번으로 제한하며 노드마다 동시에 최대 네 건을 처리합니다. 연결에 실패하면 백오프를 적용해 재시도하세요.

### 자동 프로비저닝 (JITP)

[신뢰와 범위 구성](fleet-provisioning.md#신뢰와-범위-구성)에서 설명한 대로 `fleet_provisioning.roles`에 정확한 로컬 역할을 구성하세요. JITP에는 리스너의 신뢰 번들에 공개 CA 인증서만 있으면 됩니다. 브로커의 서명 키는 사용하지 않습니다. 등록하기 전에 허용할 정책, 유형, 그룹을 생성하세요. 디바이스가 그룹에 가입한다면 역할에서 그 그룹과 상위 그룹, 그리고 그 그룹들에 이미 연결된 모든 IoT 정책을 허용해야 합니다.

다음과 같은 템플릿을 `jitp.json`으로 저장하세요. 이 예제에서는 디바이스 Common Name이 이미 역할에서 허용하는 접두사로 시작해야 합니다.

```json
{
  "Parameters": {
    "AWS::IoT::Certificate::CommonName": { "Type": "String" },
    "AWS::IoT::Certificate::Id": { "Type": "String" }
  },
  "Resources": {
    "thing": {
      "Type": "AWS::IoT::Thing",
      "Properties": { "ThingName": { "Ref": "AWS::IoT::Certificate::CommonName" } }
    },
    "certificate": {
      "Type": "AWS::IoT::Certificate",
      "Properties": { "CertificateId": { "Ref": "AWS::IoT::Certificate::Id" }, "Status": "ACTIVE" }
    },
    "policy": {
      "Type": "AWS::IoT::Policy",
      "Properties": { "PolicyName": "factory-connect" }
    }
  }
}
```

플릿 템플릿이 아니라 이름이 지정되고 활성화된 `JITP` 템플릿을 사용하세요. 템플릿을 생성할 때와 CA에 할당할 때 모두 설정된 정확한 역할 ARN에 대한 `iam:PassRole` 권한이 필요합니다.

```sh
aws_local iot create-provisioning-template --template-name factory-jitp --type JITP --enabled \
  --provisioning-role-arn arn:aws:iam::123456789012:role/local-enrollment \
  --template-body file://jitp.json
aws_local iot update-ca-certificate --certificate-id "$ca_id" \
  --new-auto-registration-status ENABLE --registration-config templateName=factory-jitp
```

또는 CA를 등록하거나 업데이트할 때 `--registration-config file://jitp-config.json`을 전달하세요. 파일에는 `roleArn`과 `templateBody`(문자열로 직렬화한 JSON 템플릿)를 넣고 `templateName`은 넣지 마세요. `DescribeCACertificate`는 설정된 `registrationConfig`를 반환하고, `ListCACertificates --template-name`은 이름이 지정된 템플릿에 연결된 CA를 나열합니다. `--remove-auto-registration`은 연결을 제거하고 자동 등록을 비활성화합니다. 수동 JITR을 사용하려면 자동 등록을 별도로 다시 활성화하세요.

JITP는 [지원하는 템플릿 기능과 제한](fleet-provisioning.md#지원하는-템플릿-기능과-제한)에 나오는 리소스와 표현식을 사용하지만, `DeviceConfiguration`, 인증서 파라미터의 기본값, 비활성 인증서는 지원하지 않습니다. 인증서 ID와 필요한 `AWS::IoT::Certificate::` 주체 필드를 선언하세요. 주체 필드는 `Country`, `Organization`, `OrganizationalUnit`, `DistinguishedNameQualifier`, `StateName`, `CommonName`, `SerialNumber`(X.509 인증서 일련번호가 아닌 주체 속성)입니다. 선언한 모든 필드는 검증된 리프 인증서에 모호하지 않은 값 하나가 있어야 합니다. `Id`는 SHA-256 DER 지문입니다.

등록할 때 브로커는 현재 등록 정보, 로컬 역할, 활성화된 템플릿의 기본 버전을 확인합니다. 새 사물, 활성 인증서, 사물의 그룹 멤버십, 정책 연결을 모두 함께 커밋하거나 아무것도 커밋하지 않습니다. 기존 사물을 수정하지 않으며 구성된 템플릿이 실패해도 수동 등록으로 전환하지 않습니다. 등록 시도는 MQTT 세션을 열거나 수동 등록 대기 이벤트를 발행하지 않고 연결을 닫습니다. 등록된 인증서로 mTLS에 다시 연결하세요. 일반 인증서 및 IoT 정책 검사를 거쳐 MQTT를 인가합니다.

로컬 CA 레지스트리는 계정 간 인증서 이전을 지원하지 않습니다.

AWS 참고 자료: [CA 인증서 관리](https://docs.aws.amazon.com/iot/latest/developerguide/manage-your-CA-certs.html), [RegisterCACertificate](https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCACertificate.html), [RegisterCertificate](https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCertificate.html), [적시 등록](https://docs.aws.amazon.com/iot/latest/developerguide/auto-register-device-cert.html), [적시 프로비저닝](https://docs.aws.amazon.com/iot/latest/developerguide/jit-provisioning.html).
