# 플릿 CSR 서명용 인증서 공급자

인증서 공급자는 [Fleet Provisioning](fleet-provisioning.md)의 MQTT `CreateCertificateFromCsr` 오퍼레이션만 재정의합니다. 서명된 HTTPS의 `CreateCertificateFromCsr`, `CreateKeysAndCertificate`, 신뢰할 수 있는 사용자의 클레임 발급은 설정된 로컬 CA를 계속 사용합니다. 일반 `fleet_provisioning` 설정과 로컬 `ca`는 유지하세요. 인증서 공급자는 부트스트랩 ID, 템플릿 인가, 소유권 토큰 검사, MQTT 리스너의 신뢰 설정을 변경하지 않습니다.

## 로컬에서 함수 바인딩

플릿 연결을 수락하는 각 노드에서 `aws_iot_config`가 가리키는 파일에 `certificate_provider_lambda`를 추가하세요.

```json
{
  "certificate_provider_lambda": {
    "origin": "https://lambda-fixture.example.test:8443",
    "ca_file": "lambda-https-ca.pem",
    "credentials": {
      "access_key_id_env": "MQX_FLEET_LAMBDA_ACCESS_KEY",
      "secret_access_key_env": "MQX_FLEET_LAMBDA_SECRET_KEY",
      "session_token_env": "MQX_FLEET_LAMBDA_SESSION_TOKEN"
    },
    "bindings": [{
      "certificate_provider_name": "factory-signer",
      "function_arn": "arn:aws:lambda:us-east-1:123456789012:function:issue-device:live",
      "issuer_ca_file": "device-issuer.pem",
      "max_validity_seconds": 31536000
    }]
  }
}
```

운영자가 지정한 정확한 HTTPS 호스트와 포트를 사용하세요. `ca_file`은 해당 HTTPS 연결의 신뢰 설정을 지정합니다. 생략하면 호스트의 신뢰 저장소를 사용합니다. 세션 토큰 환경 변수는 선택 사항입니다. 토큰이 없는 자격 증명에는 해당 필드를 생략하세요. 서명 키로 인바운드 IoT 자격 증명을 사용하면 안 됩니다. 기본 자격 증명 체인, 전달, 리디렉션, 재시도는 사용하지 않습니다. 모든 플릿 노드에서 같은 바인딩과 신뢰 설정을 사용하세요. 각 항목은 정확한 공급자 이름과 별칭이나 버전을 포함한 전체 Lambda 함수 ARN의 조합을 디바이스 인증서에 직접 서명하는 발급자 하나에 바인딩합니다. 계획된 업데이트를 위해 정확한 이름과 ARN 쌍을 여러 개 승인할 수 있지만, 한 번에 하나의 공급자만 선택됩니다.

엔드포인트는 SigV4와 5초의 네트워크 제한 시간을 적용한 [동기 Lambda `Invoke`](https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html)(`RequestResponse`)를 사용합니다. PEM 형식의 `certificateSigningRequest`, 인증된 클레임의 `principalId`(인증서 지문), 연결된 `clientId`를 전달합니다. 응답은 `X-Amz-Function-Error`가 없는 HTTP 200이어야 하며, 본문은 `certificatePem`만 포함하는 JSON 객체여야 합니다. 커넥터는 Lambda 함수를 생성하거나 권한을 부여하거나 AWS 리소스를 프로비저닝하는 API를 호출하지 않습니다.

## 선택한 공급자 등록 또는 변경

[로컬에서 실행해 보기](endpoint.md#로컬에서-실행해-보기)에 나오는 `aws_local`을 사용하세요. 공급자 ARN은 `arn:aws:iot:REGION:ACCOUNT:certificateprovider/NAME`이며 함수 ARN은 같은 리전과 계정에 속해야 합니다. 로컬 SDK 보안 주체에 정확한 리소스에 대한 정확한 관리 액션 권한을 부여하세요. `ListCertificateProviders`는 `*`를 사용합니다. 생성 시 초기 태그를 지정하려면 공급자 ARN에 대한 `iot:TagResource` 권한도 필요합니다.

```sh
aws_local iot create-certificate-provider \
  --certificate-provider-name factory-signer \
  --lambda-function-arn arn:aws:lambda:us-east-1:123456789012:function:issue-device:live \
  --account-default-for-operations CreateCertificateFromCsr
aws_local iot describe-certificate-provider --certificate-provider-name factory-signer
```

로컬 리전과 계정 조합별로 공급자는 최대 하나입니다. 목록 조회는 연속 토큰 없이 항목이 없거나 하나인 전체 결과를 반환합니다. 선택 사항인 `clientToken`을 사용하면 해당 공급자가 존재하는 동안 동일한 생성 요청을 여러 번 보내도 결과가 달라지지 않습니다. 함수 ARN을 바꾸려면 `update-certificate-provider`를 사용하고, 로컬 MQTT CSR 서명으로 되돌리려면 `delete-certificate-provider`를 사용하세요. 업데이트와 삭제는 클라우드 전파를 기다리지 않고 커밋 시점에 적용됩니다. 이전에 발급된 인증서는 무효화하지 않습니다. 메타데이터를 등록하는 것만으로는 네트워크 호출이 허용되지 않습니다. 선택한 공급자가 바인딩되어 있지 않거나 사용할 수 없거나 유효하지 않은 결과를 반환하면 MQTT 요청이 거부되며 브로커는 로컬 CA로 대체하지 않습니다. 이미 바뀐 공급자 선택을 기준으로 준비된 콜백의 결과는 커밋할 수 없습니다.

브로커는 공급자 콜백을 최대 10초 동안 기다리며, 이를 초과하면 MQTT 요청을 거부합니다.

## 인증서 요구 사항

함수는 CSR의 주체 및 공개 키가 담긴 PEM 형식의 TLS 클라이언트 리프 인증서 하나를 반환해야 합니다. `issuer_ca_file`의 인증서가 직접 서명해야 합니다. 체인을 반환하거나 같은 이름의 다른 발급자를 사용하면 인정되지 않습니다. [지원되는 디바이스 키 및 서명 알고리즘](certificate-authorities.md#ca-등록)을 사용하고 키 용도는 디지털 서명, 확장 키 용도는 클라이언트 인증으로 지정하세요. CA 인증서를 반환하거나 키 용도에 인증서 서명을 넣거나 확장 키 용도에 모든 용도를 허용하는 값을 넣으면 안 됩니다. 리프 인증서는 브로커가 요청한 시점부터 완료 시점까지 유효해야 하고, 그 유효 기간은 발급자 인증서의 유효 기간 이내이면서 `max_validity_seconds`를 넘지 않아야 합니다(기본값 365일, 허용 범위 1~315360000초). 서명자와 브로커의 시계를 동기화하고, 요청 시점을 포함하도록 발급자 인증서의 유효 기간 안에서 리프 인증서의 유효 시작 시각을 앞당기세요.

발급자를 고정해도 TLS 신뢰 루트가 추가되지는 않습니다. 재정의를 적용하기 전에 플릿 MQTT 리스너가 발급된 디바이스 인증서의 체인을 검증하도록 구성하세요. 검증된 공개 인증서 자료만 레지스트리에 저장되며 CSR의 개인 키는 디바이스에 남습니다. 반환된 인증서는 여전히 `PENDING_ACTIVATION` 상태에서 시작하며 일반 프로비저닝 프로토콜로 소유권을 요청해야 합니다.
