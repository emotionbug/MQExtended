# SigV4 기반 MQTT over WebSocket

이 문서를 따라 SigV4를 사용하는 보안 WebSocket으로 AWS IoT 디바이스를 연결하고 로컬 인증서 정책으로 MQTT 작업을 인가하세요.

## 디바이스 리스너 설정

브로커 JSON의 `listeners`에 전용 리스너를 추가하세요. `aws_iot_websocket`은 서명에 사용하는 `Host` 값이며, 기본 포트를 사용하지 않으면 포트도 포함합니다. 이 값은 REST 엔드포인트에 대해 `DescribeEndpoint`가 계속 반환하는 `endpoint_address`와 별개입니다.

```json
{
  "port": 9443,
  "host": "127.0.0.1",
  "protocol": "websockets",
  "certfile": "/path/to/server.pem",
  "keyfile": "/path/to/server.key",
  "aws_iot_websocket": "127.0.0.1:9443"
}
```

디바이스 SDK가 설정된 리전과 로컬 키를 사용해 `wss://127.0.0.1:9443/mqtt`로 연결하도록 하세요. 서버 인증서는 접속 호스트와 일치해야 합니다. 리스너는 `mqtt` 하위 프로토콜과 `iotdevicegateway` 범위의 SigV4 사전 서명된 쿼리를 포함한 직접 TLS 연결의 HTTP/1.1 `GET /mqtt` 업그레이드만 받아들입니다. TLS와 Upgrade의 시간 한도는 합해서 5초이며 `packet_buffer_size`는 요청 헤더 크기를 제한합니다. `websockets_origin`을 설정했다면 요청에 있는 `Origin`은 설정 항목 하나와 정확히 일치해야 합니다. 이 리스너에서는 PROXY 프로토콜, 클라이언트 인증서 인증, 사용자 이름 또는 클라이언트 ID 다시 쓰기, 마운트 지점을 지원하지 않습니다. 일반 WebSocket 리스너는 AWS 인증을 사용하지 않습니다.

## 등록된 디바이스 인가

`iot.json`에서 `policy_target`으로 각 WSS 액세스 키를 해당 로컬 인증서 등록 시 반환된 정확한 ARN(`arn:aws:iot:REGION:ACCOUNT:cert/CERTIFICATE_ID`)에 바인딩하고 `"allow_wss": true`를 설정하세요. 자격 증명을 HTTPS에도 사용하더라도 두 설정이 모두 필요합니다. 이는 로컬 디바이스 바인딩이며 AWS IAM 역할이나 STS 교환이 아닙니다. `allow` 목록은 REST 작업만 허용합니다. WSS 전용 자격 증명에는 이 목록을 생략하세요. 사전 서명된 URL은 비밀 정보로 취급하고 로그에 남기지 마세요.

인증서는 현재 활성 상태이고 유효해야 합니다. 연결된 정책의 기본 버전은 명시적 거부를 포함해 MQTT 작업을 인가합니다. 인증서가 등록된 사물(Thing)에 연결되어 있고 클라이언트 ID가 사물 이름과 일치하면 해당 사물이 속한 그룹의 정책도 적용됩니다. 서명 키와 MQTT 사용자 이름 및 비밀번호는 MQTT 권한을 부여하지 않습니다. 설정된 로컬 리전 및 계정에서 다음 권한을 부여하세요.

| 액션 | 리소스 접미사 |
| --- | --- |
| `iot:Connect` | `client/CLIENT_ID` |
| `iot:Publish` | `topic/TOPIC_NAME` (Will 메시지에도 적용) |
| `iot:Subscribe` | `topicfilter/TOPIC_FILTER` |
| `iot:Receive` | 전달 건별 `topic/TOPIC_NAME` |

`topicfilter` ARN의 `#`와 `+`는 MQTT 필터 문자 그대로이며 정책 와일드카드가 아닙니다. 구독 권한 항목은 전달을 허용하지 않습니다. 서명이 잘못되었거나 명시적으로 허용하지 않았거나 인증서가 비활성 상태라면 다른 인증 방식으로 전환하지 않고 Upgrade를 거부합니다. 유효한 Upgrade가 CONNECT를 허용하는 것은 아닙니다. 브로커는 MQTT 작업에 대해 현재 인증서와 정책을 다시 확인합니다.
