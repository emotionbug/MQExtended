# Fleet Provisioning

MQExtended는 [AWS IoT Fleet Provisioning MQTT API](https://docs.aws.amazon.com/iot/latest/developerguide/fleet-provision-api.html)와 템플릿 및 버전 관리, `CreateProvisioningClaim`, `RegisterThing`을 위한 서명된 REST API를 구현합니다. 기본적으로 두 프로비저닝 방식 모두 로컬 인증 기관(CA)과 레지스트리를 사용합니다. AWS 계정이 필요하지 않으며 AWS 역할을 맡지 않습니다. MQTT의 `CreateCertificateFromCsr`에 한해 [플릿 CSR 서명용 인증서 공급자](certificate-provider.md)로 기본 동작을 재정의할 수 있습니다. 키 생성과 HTTPS의 인증서 오퍼레이션은 계속 로컬 CA를 사용합니다.

[자동 프로비저닝 (JITP)](certificate-authorities.md#자동-프로비저닝-jitp)는 직접 서명하는 CA를 고정한 상호 TLS(mTLS) 리스너에서 설정된 역할과 템플릿 엔진을 재사용합니다. JITP는 미리 발급받은 디바이스 인증서를 등록하며, 로컬 서명용 `ca`나 부트스트랩 인증서는 필요하지 않습니다.

## 신뢰와 범위 구성

1. Fleet Provisioning을 사용하려면 [AWS IoT HTTPS 엔드포인트](endpoint.md)를 설정하세요. 디바이스 인증서 서명 전용 `ca`와, `aws_iot_certificate: true`, `require_certificate: true`, 서명 CA를 포함하는 신뢰 저장소를 갖춘 TCP MQTT TLS 리스너를 구성하세요. 일반 MQTT, WSS, 사용자 지정 권한 부여자(custom authorizer), PROXY, 도메인에 바인딩된 리스너 및 적시 등록 리스너에서는 부트스트랩을 사용할 수 없습니다.
2. 엔드포인트 JSON에 로컬 프로비저닝 역할을 명시적으로 추가하세요. ARN은 이 설정의 레이블이며 자격 증명이 아닙니다. 역할은 지정된 접두사 범위에서 새 사물(Thing) 이름을 생성하고, 목록에 명시된 기존 로컬 정책, 사물 유형, 사물 그룹만 연결할 수 있도록 허용합니다. 그룹 계층을 사용하는 경우 허용된 각 그룹의 상위 그룹을 `thing_groups`에 포함하세요. 디바이스 운영자에게는 템플릿을 선택할 권한만 부여하세요. 템플릿의 정책이나 운영자 설정을 편집할 권한은 부여하지 마세요.

   ```json
   {
     "fleet_provisioning": {
       "roles": {
         "arn:aws:iam::123456789012:role/local-enrollment": {
           "thing_name_prefix": "factory-",
           "policies": ["factory-connect"],
           "thing_types": ["factory-sensor"],
           "thing_groups": ["manufacturing"]
         }
       },
       "register_thing_role": "arn:aws:iam::123456789012:role/local-enrollment",
       "claim_certificates": {}
     }
   }
   ```

   `register_thing_role`과 `claim_certificates`는 선택 사항입니다. 인라인 REST `RegisterThing`을 금지하려면 전자를 생략하세요. 서비스를 제공하는 모든 노드에서 같은 역할, CA 신뢰 설정, 클레임 인증서 매핑을 사용하세요. 엔드포인트 JSON의 변경 사항은 재시작하면 적용됩니다.
3. 디바이스를 등록하기 전에 참조할 디바이스 정책, 사물 그룹, 사물 유형을 생성하세요. 기존 디바이스 정책은 `iot:Connection.Thing.ThingName`을 `iot:Connect`에 사용해 새 인증서가 관계없는 사물의 이름으로 연결하지 못하게 할 수 있습니다. 배포 자격 증명에는 템플릿 수명 주기에서 필요한 액션을 부여하세요. 생성 및 목록 조회에는 `"resource": "*"`를 사용합니다. 이름이 지정된 템플릿에 대한 액션에는 `arn:aws:iot:REGION:ACCOUNT:provisioningtemplate/NAME`을 사용합니다. 템플릿을 생성하거나 해당 역할을 변경하려면 정확한 역할 ARN에 대한 `iam:PassRole` 권한도 필요합니다. 생성 시 초기 태그를 지정하려면 `iot:TagResource` 권한을 `"*"`에 추가로 부여해야 합니다.

## 템플릿 생성

다음과 같은 문서를 `factory.json`으로 저장하세요. 이 역할은 임의의 이름이 아니라 `factory-`로 시작하는 이름만 허용하며, 정책과 그룹에도 승인된 리터럴 값만 허용합니다.

```json
{
  "Parameters": { "Serial": { "Type": "String" } },
  "Resources": {
    "thing": {
      "Type": "AWS::IoT::Thing",
      "Properties": {
        "ThingName": { "Fn::Join": ["", ["factory-", { "Ref": "Serial" }]] },
        "AttributePayload": { "serial": { "Ref": "Serial" } },
        "ThingTypeName": "factory-sensor",
        "ThingGroups": ["manufacturing"]
      }
    },
    "certificate": {
      "Type": "AWS::IoT::Certificate",
      "Properties": {
        "CertificateId": { "Ref": "AWS::IoT::Certificate::Id" },
        "Status": "ACTIVE",
        "ThingPrincipalType": "EXCLUSIVE_THING"
      }
    },
    "policy": {
      "Type": "AWS::IoT::Policy",
      "Properties": { "PolicyName": "factory-connect" }
    }
  },
  "DeviceConfiguration": { "serial": { "Ref": "Serial" } }
}
```

모든 명령에는 엔드포인트 가이드의 `aws_local` 도우미를 사용하세요.

```sh
aws_local iot create-provisioning-template --template-name factory --enabled \
  --provisioning-role-arn arn:aws:iam::123456789012:role/local-enrollment \
  --template-body file://factory.json
aws_local iot create-provisioning-template-version --template-name factory \
  --template-body file://factory.json --set-as-default
```

템플릿은 명시적으로 활성화하지 않으면 비활성 상태입니다. 기본 버전을 변경하면 다음 등록부터 적용됩니다. 템플릿을 삭제해도 이 템플릿으로 프로비저닝한 디바이스는 제거되지 않습니다. 템플릿에는 버전을 최대 다섯 개 둘 수 있으며, 기본 버전을 직접 삭제할 수 없습니다. Fleet Provisioning은 기본 유형인 `FLEET_PROVISIONING`을 사용합니다. `JITP` 템플릿은 클레임이나 MQTT 등록에 사용할 수 없고, CA 등록에서 플릿 템플릿을 선택할 수 없습니다.

## 부트스트랩 인증서 확보

- **신뢰할 수 있는 사용자:** 설치 담당자에게 팩토리 템플릿 ARN의 `iot:CreateProvisioningClaim` 권한만 있는 별도의 로컬 자격 증명을 제공하세요. 그 자격 증명으로 `aws_local iot create-provisioning-claim --template-name factory`를 실행하세요. 반환된 `certificatePem`과 `keyPair.PrivateKey`를 디바이스로 안전하게 전송하세요. 클레임은 해당 템플릿에만 사용할 수 있으며, TLS 인증서 자체를 포함해 5분 후 만료됩니다. `ListCertificates`에 표시되지 않습니다.
- **정적 클레임:** 해당 MQTT 리스너가 신뢰하는 TLS 클라이언트 인증서를 준비하세요. 인증서 제어 API(예: `register-certificate-without-ca`)로 `ACTIVE` 상태로 등록하세요. 사물이나 IoT 정책에는 연결하지 마세요. DER 인증서의 소문자 SHA-256 지문을 명시적인 허용 템플릿 이름 목록과 함께 `claim_certificates`에 넣으세요(예: `"<64-hex-fingerprint>": ["factory"]`). 이 설정과 활성 상태의 등록이 모두 필요합니다. CA 없이 등록한 `SNI_ONLY` 인증서에는 MQTT TLS SNI가 필요하므로 IP 주소만 사용하지 말고 DNS 이름으로 연결하세요. 정적 부트스트랩 인증서가 침해되면 즉시 비활성화하세요.

## 디바이스 프로비저닝

1. 부트스트랩 인증서와 키를 사용해 `mqx-bootstrap-`으로 시작하는 새 클라이언트 ID로 연결하세요. Clean Session/Clean Start를 사용하고 영속 세션이나 Will 메시지는 사용하지 마세요. 부트스트랩 세션에서는 애플리케이션 데이터를 발행하거나 구독할 수 없으며, 등록된 디바이스의 세션을 재개할 수 없습니다.
2. 발행하기 전에 아래 요청에 해당하는 정확한 `/accepted` 및 `/rejected` 토픽을 구독하세요. 모든 토픽은 `$aws/`로 시작합니다. `json` 또는 `cbor`를 선택하세요. CBOR 요청에서는 텍스트 키와 값으로 구성된 맵을 사용합니다.

   | 요청 토픽 | 페이로드 |
   | --- | --- |
   | `$aws/certificates/create/json` | 빈 페이로드(새 인증서와 개인 키 반환) |
   | `$aws/certificates/create-from-csr/json` | `{"certificateSigningRequest":"<signed PEM CSR>"}`(개인 키는 디바이스에 유지) |
   | `$aws/provisioning-templates/factory/provision/json` | `{"certificateOwnershipToken":"<returned token>","parameters":{"Serial":"1234"}}` |

3. 생성 요청과 **같은 TLS/MQTT 연결**에서 `provision`을 보내세요. 새 인증서는 원자적 등록이 성공할 때까지 `PENDING_ACTIVATION` 상태입니다. 일회용 소유권 토큰은 1시간 이내에 만료되며 클레임 인증서와 클라이언트 ID가 같더라도 다른 연결로 이전할 수 없습니다. 연결이 끊어지면 다시 연결해 처음부터 시작하세요. 연결이 닫히거나 인계되거나 브로커가 종료되면 브로커는 처리 중인 요청을 폐기합니다. 사용하지 않은 대기 중 인증서는 만료 후 제거됩니다. 대기 중인 인증서를 삭제하면 토큰은 즉시 무효화됩니다. 신뢰할 수 있는 사용자의 클레임은 5분의 유효 시간이 지나면 등록을 완료할 수 없습니다.
4. 성공하면 영구 인증서와 반환된 개인 키(또는 CSR의 개인 키)를 저장하고 클레임 세션의 연결을 해제하세요. 그런 다음 디바이스 인증서를 사용하고 반환된 `thingName`을 클라이언트 ID로 지정하여 다시 연결하세요. 비밀 정보가 담긴 응답은 민감한 데이터로 다루세요. 브로커는 여전히 인가된 원래 연결에만 이 응답을 씁니다. 일치하는 구독자에게 발행하지 않으며 나중에 전달하기 위해 보관하거나 큐에 넣지도 않습니다.

## 지원하는 템플릿 기능과 제한

- 사물 이름, 속성, `DeviceConfiguration`에서 기본값이 있는 `String` 파라미터, 리터럴 값, `Ref`, `Fn::Join`, `Fn::FindInMap`을 사용할 수 있습니다. JSON 템플릿 본문은 10,240바이트로 제한됩니다. MQTT 요청 및 응답 페이로드는 64 KiB로 제한됩니다. 새 사물 이름을 사용하세요. 프로비저닝은 기존 사물을 업데이트하거나 기존 연결을 재할당하거나 그룹 또는 속성을 재정의하지 않습니다.
- 사물과 인증서는 각각 정확히 하나여야 하며, 리터럴 `PolicyName`으로 지정하는 정책은 최대 열 개까지 허용됩니다. `ThingTypeName`과 `ThingGroups`의 이름은 리터럴이어야 합니다. 인증서 상태는 `ACTIVE`(기본값) 또는 `INACTIVE`입니다. 의도적으로 비활성 상태로 두고 연결에 성공한 인증서는 등록된 상태로 남지만 인증에는 사용할 수 없습니다. 보안 주체 연결 유형은 `EXCLUSIVE_THING` 또는 `NON_EXCLUSIVE_THING`일 수 있습니다.
- MQTT 템플릿은 예약된 `AWS::IoT::Certificate::Id` 참조를 사용해야 합니다. 반면 REST `RegisterThing`은 연결되지 않은 유효한 비활성 로컬 인증서의 `CertificateId` **하나** 또는 로컬 발급에 사용할 `CertificateSigningRequest`를 받습니다. 두 형식 모두 설정된 `register_thing_role`을 사용하며 공개 인증서 PEM과 리소스 ARN을 반환합니다.
- 프로비저닝 전 후크, 인라인 정책 생성, 프로비저닝 템플릿 내의 인증서 또는 CA PEM, 결제 그룹, 패키지 버전, 임의 함수, 재정의 설정은 지원하지 않습니다. 이 기능을 사용하는 요청은 디바이스를 부분적으로 등록하지 않고 실패합니다.

[루프백 SDK 및 MQTT/TLS 테스트](../../../scripts/test-iot-provisioning-sdk.py)는 [SDK 스모크 테스트](../contributing/testing.md#클라이언트-sdk-상호-운용성)와 같은 의존성을 사용하며 임시 자격 증명을 로컬에서 생성합니다.
