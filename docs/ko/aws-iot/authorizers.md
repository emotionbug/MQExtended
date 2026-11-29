# 사용자 지정 권한 부여자

사용자 지정 권한 부여자(custom authorizer)는 기본적으로 꺼져 있습니다. 이 기능은 등록된 디바이스용 상호 TLS(mTLS) MQTT 리스너, SigV4 WebSocket 리스너, 일반 MQTT 리스너와 별개입니다. 권한 부여자를 등록해도 Lambda를 호출하거나 리스너를 변경하지 않습니다. 브로커는 거부된 사용자 지정 권한 부여자 요청을 비밀번호 파일, 인증서, 익명 또는 SigV4 요청으로 다시 처리하지 않습니다.

## 권한 부여자를 Lambda에 바인딩

[AWS IoT HTTPS 엔드포인트](endpoint.md)의 JSON에 `authorizer_lambda`를 추가하세요.

```json
{
  "authorizer_lambda": {
    "origin": "https://localhost:9447",
    "region": "us-east-1",
    "ca_file": "local-lambda-ca.pem",
    "credentials": {
      "access_key_id_env": "MQX_LAMBDA_ROLE_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_LAMBDA_ROLE_SECRET_ACCESS_KEY",
      "session_token_env": "MQX_LAMBDA_ROLE_SESSION_TOKEN"
    },
    "bindings": [
      {
        "authorizer_name": "device-tokens",
        "function_arn": "arn:aws:lambda:us-east-1:123456789012:function:Example:live"
      }
    ],
    "allow_http_publish": false
  }
}
```

`origin`은 URL 템플릿이 아니라 검증된 단일 HTTPS 호스트와 포트입니다. `ca_file`을 지정하면 클라이언트는 그 CA 파일만 신뢰합니다. 경로는 IoT JSON을 기준으로 한 상대 경로입니다. 지정하지 않으면 클라이언트는 시스템 TLS 신뢰 저장소를 사용합니다. 함수 이름과 한정자는 요청 입력이 아니라 운영자가 지정한 정확한 바인딩에서 가져옵니다. 권한 부여자의 이름과 저장된 함수 ARN이 모두 바인딩과 일치해야 합니다. 브로커는 설정된 `lambda` SigV4 범위로 서명한 동기 Lambda `Invoke` 요청을 보냅니다. AWS 자격 증명 체인을 사용하거나, 리디렉션을 따르거나, Lambda 권한을 설정하거나, 호출자가 선택한 역할을 맡지 않습니다.

`bindings`에 있는 정확한 한정 ARN에 대해서만 `lambda:InvokeFunction` 권한이 있는 전용 역할의 자격 증명을 사용하세요. 인바운드 IoT 서명 키를 여기에 사용하지 마세요. 운영자가 전용 장기 키를 의도적으로 사용하는 경우에만 `session_token_env`를 생략하세요. 브로커는 시작할 때 지정된 환경 변수를 읽습니다. 만료된 역할 자격 증명을 교체하려면 브로커를 재시작하세요. 모든 노드에서 동일한 바인딩, TLS 신뢰 설정, 역할 권한 범위를 사용하세요. 제공되는 테스트는 합성 자격 증명으로 루프백에서 실제 TLS 연결에서 서명된 Invoke 요청을 보내고 응답을 받으며 AWS를 호출하지 않습니다. 대상으로 AWS를 지정하면 통상적인 호출, 데이터 처리 및 과금이 적용됩니다.

## AWS CLI 또는 SDK로 권한 부여자 관리

[AWS IoT HTTPS 엔드포인트](endpoint.md)의 설명에 따라 로컬 SigV4 엔드포인트를 사용하세요. 필요한 `iot:` 제어 액션마다 권한을 부여하세요. 권한 부여자별 리소스는 `arn:aws:iot:REGION:ACCOUNT:authorizer/NAME`이며 `SetDefaultAuthorizer`에도 이를 사용합니다. `ListAuthorizers`, `DescribeDefaultAuthorizer`, `ClearDefaultAuthorizer`에는 계정 전체에 적용되는 권한 항목(grant)을 사용하세요. 생성 시 초기 태그를 지정하려면 `iot:TagResource` 권한도 필요합니다. 기본 권한 부여자를 삭제하거나 비활성화하기 전에 기본 설정을 해제하세요. 권한 부여자를 생성할 때 `signingDisabled`를 명시적으로 설정하지 않으면 서명이 활성화됩니다. 업데이트로는 이 설정을 변경할 수 없습니다.

```sh
jq -n --rawfile signing device-token-public.pem '{signing:$signing}' > public-keys.json
aws_local iot create-authorizer --authorizer-name device-tokens \
  --authorizer-function-arn arn:aws:lambda:us-east-1:123456789012:function:Example:live \
  --status ACTIVE --token-key-name device-token \
  --token-signing-public-keys file://public-keys.json
aws_local iot set-default-authorizer --authorizer-name device-tokens
```

RSA SPKI `PUBLIC KEY` PEM(2048–4096비트)을 사용하세요. 브로커는 키 교체를 위해 이름이 지정된 키를 최대 두 개까지 허용합니다. 토큰의 원본 바이트 그대로 RSA PKCS#1 v1.5와 SHA-256을 사용해 서명을 계산한 뒤 base64로 인코딩하세요. 서명용 개인 키는 브로커 설정에 넣지 마세요. `aws_local iot test-invoke-authorizer --authorizer-name device-tokens --token ... --token-signature ...`로 콜백을 테스트하세요. SDK는 HTTP, MQTT, TLS 컨텍스트도 받습니다. 테스트 페이로드와 셸 기록은 자격 증명으로 취급하세요. `TestInvokeAuthorizer`는 API 본문에 명시한 테스트 컨텍스트를 보내고, 디바이스 요청과 동일한 바인딩 및 토큰 검증을 수행하며, 테스트 데이터를 Raft에 커밋하지 않고 AWS 형식의 정책 문서 문자열을 반환합니다.

## 디바이스 연결

인증서와 키 쌍을 갖춘 전용 `mqtt` 또는 `websockets` TCP 리스너에 `aws_iot_authorizer`를 설정하세요. 값은 TLS의 DNS 호스트 이름이며, 기본값이 아닌 포트를 쓰면 포트도 포함합니다(예: 루프백에서 `localhost:9448`). PROXY, mTLS, `aws_iot_websocket`, 도메인 바인딩, 클라이언트 ID 다시 쓰기, 마운트 지점과 함께 사용할 수 없습니다. 두 전송 방식 모두 설정한 DNS 호스트 이름을 SNI로 보내세요. AWS에서 사용자 지정 인증을 사용하는 순수 MQTT는 포트 443을 사용하지만, MQExtended에서는 전용 포트를 명시할 수 있습니다.

- **TLS를 통한 MQTT:** ALPN `mqtt`를 협상하세요. 사용자 이름을 `username?x-amz-customauthorizer-name=NAME&device-token=TOKEN&x-amz-customauthorizer-signature=SIGNATURE`로 설정하세요. 쿼리에 추가하기 전에 각 값을 퍼센트 인코딩하세요. 이름을 생략하면 설정된 기본 권한 부여자를 사용합니다. 이벤트에는 `?` 앞의 사용자 이름, 실제로 전송된 클라이언트 ID, 전송된 비밀번호가 있다면 이를 base64로 인코딩한 값, 선택된 토큰, TLS SNI 이름이 보존됩니다. 서명이 비활성화된 권한 부여자에는 토큰과 서명을 생략할 수 있습니다. 그래도 인증하려면 인증 성공을 나타내는 Lambda 응답과 일치하는 IoT 정책이 필요합니다.
- **WSS를 통한 MQTT:** `GET /mqtt`, 설정된 `Host`, WebSocket 하위 프로토콜 `mqtt`를 사용하세요. 자격 증명은 Upgrade 헤더나 쿼리에 넣거나, ALPN `mqtt`를 사용해 MQTT CONNECT에서 전달하세요. 자격 증명 출처를 혼용하지 마세요. Upgrade에서 자격 증명을 받았더라도 브로커는 MQTT CONNECT를 수락하기 전에 토큰과 정책을 확인합니다. 관련 전송 필드와 명시적으로 선택된 권한 부여자 파라미터만 전달합니다. 브라우저 쿠키, WebSocket 키, SigV4 자격 증명은 전달하지 않습니다.
- **HTTPS Publish:** `allow_http_publish: true`로 별도로 활성화하세요. IoT HTTPS 엔드포인트로 TLS를 통해 `POST /topics/TOPIC`을 보내고, 헤더 또는 쿼리에 권한 부여자 이름, 토큰, 서명을 넣으세요. 쿼리 값은 퍼센트 인코딩하세요. 브라우저 클라이언트는 헤더에도 퍼센트 인코딩한 서명을 보낼 수 있습니다. AWS 인증 필드가 하나라도 있으면 요청은 서명된 경로에서 처리됩니다. 잘못되었거나 거부된 SigV4 요청에서는 권한 부여자를 시도하지 않습니다. 사용자 지정 인증 경로는 제어, retained 메시지, Jobs, 섀도 REST API를 인가하지 않습니다. `enableCachingForHttp`가 설정되면 동일한 영속 TLS 연결에서 자격 증명 컨텍스트가 같은 요청은 정책 만료 시점까지 하나의 정책을 재사용합니다. 토픽 인가는 요청마다 수행합니다.

## 콜백 정책과 유효 기간

콜백은 `isAuthenticated: true`, 영문자와 숫자로 구성된 `principalId`, 실행 가능한 IoT 정책 문서 한 개에서 열 개를 반환해야 합니다. 각 문서는 최대 2,048자입니다. `refreshAfterInSeconds`는 AWS의 300–86,400초 범위로 반환하세요. `disconnectAfterInSeconds`의 범위도 같고 기본값은 86,400입니다. 브로커는 토큰과 비밀번호를 보관해 Lambda를 다시 호출하는 대신 두 기한 중 먼저 도달하는 시점에 MQTT 연결을 닫습니다. 새 인가 결정을 받으려면 다시 연결하세요. 권한 부여자를 업데이트하거나 제거하면 기한이 지나지 않았더라도 이전 정책이 무효화됩니다. 콜백 거부, 시간 초과, 잘못된 서명, 사용할 수 없는 바인딩, 지원하지 않는 정책은 모두 접근을 거부합니다.

평가된 IoT `Connect`, `Publish`, `Subscribe`, `Receive` 권한만 디바이스 액션을 허용할 수 있습니다. 일치하는 `Deny`는 어느 문서에 있든 우선합니다. 사용자 지정 인증은 등록된 사물(Thing)이나 인증서의 ID를 확립하지 않습니다. 다른 콜백이 같은 클라이언트 ID에 대한 리스를 획득하더라도 MQTT 보안 주체는 다른 보안 주체의 영속 세션을 읽을 수 없습니다. 복제된 상태에는 정확한 클라이언트와 리스에 바인딩된, 크기가 제한되고 만료되는 정책 스냅샷을 보관합니다. CONNECT 자격 증명, 테스트 입력, Lambda 서명 키, 원본 콜백 본문은 보관하지 않습니다.
