# KMS 서명 CONNECT

비대칭 KMS 키로 서명할 AWS IAM 권한이 있는 클라이언트가 **자체 MQExtended 브로커**에 로그인하도록 하려면 `mqext_kms.so`를 사용하세요. 이 플러그인은 AWS IoT Core를 사용하거나 AWS 액세스 키를 검증하지 않습니다. 별도의 AWS IoT 호환 엔드포인트는 [AWS IoT HTTPS 엔드포인트](../aws-iot/endpoint.md)를 참고하세요. 플러그인은 고정한 공개 키로 서명을 로컬에서 검증하며 AWS를 호출하지 않습니다.

## 리스너 설정

`mqext_kms.so`는 일반 빌드에만 있습니다. **MQTT 클라이언트 로그인**에 서명하는 기능입니다. [DB 연결](../operate/cluster.md#aws)이나 [로컬 저장소 암호화](../operate/storage-encryption.md)와 다릅니다. 다음 TLS 리스너를 저장 설정과 합치세요.

```json
{
  "per_listener_settings": true,
  "listeners": [
    {
      "port": 8883,
      "protocol": "mqtt",
      "certfile": "/etc/mqextended/tls/server.pem",
      "keyfile": "/etc/mqextended/tls/server-key.pem",
      "listener_allow_anonymous": false,
      "allow_zero_length_clientid": false,
      "acl_file": "/etc/mqextended/clients.acl",
      "plugins": [
        {
          "path": "mqext_kms.so",
          "options": {
            "audience": "mqtt.example.com",
            "public_key_sensor": "/etc/mqextended/keys/sensor.pem"
          }
        }
      ]
    }
  ]
}
```

라이브러리 이름으로 내장 코드를 선택하므로 `.so`를 설치하지 않습니다. 브로커는 MQTT 또는 WebSocket 리스너 자체의 TLS, 내장 `acl_file` 설정, CONNECT에 명시한 클라이언트 ID를 요구합니다. 이 리스너는 익명 접근을 허용하거나 `use_username_as_clientid`, `use_identity_as_username`, `use_subject_as_username`, `password_file` 또는 다른 인증 플러그인을 사용할 수 없습니다. TLS 클라이언트 인증서를 MQTT 사용자 이름으로 사용하지 않으면서도 인증서를 요구할 수 있습니다. 플러그인 객체의 `deny_special_chars` 옵션은 적용되지 않습니다.

MQTT 보안 주체마다 별도의 비대칭 RSA `SIGN_VERIFY` KMS 키를 사용하세요. KMS `GetPublicKey`가 반환하는 SubjectPublicKeyInfo(AWS CLI 출력에서는 Base64로 인코딩된 DER)를 사용해 사용자 이름마다 `-----BEGIN PUBLIC KEY-----` PEM 파일 하나를 고정하세요. 신뢰할 수 없는 사용자가 이 파일을 변경하지 못하도록 보호하세요. 고정한 키와 `RSASSA_PKCS1_V1_5_SHA_256`으로 KMS `Sign`을 호출할 수 있는 사람은 누구든 해당 키에 설정된 사용자 이름으로 로그인할 수 있습니다. 서로의 토큰을 받아들이면 안 되는 배포에는 각기 다른 대상 값을 설정하세요.

## 토큰 형식

CONNECT를 보낼 때마다 대소문자를 구분하는 사용자 이름을 그대로 보내고, MQTT 비밀번호로 컴팩트 형식의 JWS를 보내세요. 보호 헤더에는 `alg: RS256`과 `typ: JWT`만 들어갑니다. 페이로드에는 다음 항목만 들어갑니다.

- `aud`: 설정한 대상 값과 정확히 일치해야 합니다. 최대 255바이트의 비어 있지 않은 출력 가능한 ASCII 문자열입니다.
- `sub`: 정확한 MQTT 사용자 이름으로, `[A-Za-z0-9_-]{1,64}`와 일치해야 합니다.
- `client_id`: 실제 MQTT 클라이언트 ID입니다. `<username>.<suffix>` 형식이며 접미사는 `[A-Za-z0-9_-]{1,128}`과 일치해야 합니다.
- `iat`와 `exp`: Unix 시간을 초 단위 정수로 표현하며 `1 <= exp - iat <= 60`을 만족해야 합니다. 브로커는 `iat`가 현재보다 최대 5초 뒤인 경우까지 허용하며 `exp`에 도달하면 토큰을 거부합니다. 브로커와 서명자의 시계를 동기화하세요.

## 보안 한계

서버 인증서와 호스트 이름을 검증하는 TLS를 사용하세요. 토큰은 만료될 때까지 해당 사용자 이름과 클라이언트 ID로 재사용할 수 있으므로 로그에 남기거나 평문 연결로 전송하지 마세요. 만료는 로그인에만 영향을 주며 이미 맺은 연결을 종료하지는 않습니다. SIGHUP과 자동 ACL 다시 로드로 인가를 갱신할 때 이미 수락한 토큰을 다시 검사하지 않습니다. 대상 값을 바꾸거나 고정한 공개 키를 교체 또는 폐기하려면 재시작하세요. KMS 서명만 비활성화해도 이미 발급한 토큰이 무효화되거나 기존 MQTT 클라이언트의 연결이 끊어지지는 않습니다.

내장 ACL은 Will 메시지와 retained 메시지에 대한 검사를 포함해 발행과 전달 권한을 결정합니다. 예를 들어 `pattern readwrite sensors/%u/#`는 인증된 사용자의 토픽 하위 트리로 트래픽을 제한합니다. 성공한 SUBACK이 전달 권한까지 부여하지는 않습니다. MQTT 클라이언트 ID와 세션은 리스너와 클러스터 노드 간에 공유되므로 서로 신뢰하지 않는 ID 도메인을 같은 브로커나 클러스터에서 섞지 마세요. 특히 임의의 ID를 허용하는 KMS 미사용 리스너는 KMS 클라이언트의 세션을 인계받을 수 있습니다.
