# MQTT 연결 관리

이 문서를 따라 AWS IoT 데이터 영역 API를 통해 등록된 MQTT 디바이스의 연결을 조회하거나 끊고, 구독 목록을 보거나 직접 메시지를 보내세요.

`GetConnection`, `DeleteConnection`, `ListSubscriptions`, `SendDirectMessage`에는 `iot-data` 클라이언트를 사용하세요. `iot:` 액션을 각각 `arn:aws:iot:REGION:ACCOUNT:client/CLIENT_ID`에 허용하고, ARN에는 원래 클라이언트 ID를 사용하세요. SDK가 이 ID를 URL 세그먼트 하나로 인코딩하게 하세요. 이 액션은 등록된 IoT 인증서로 인증된 디바이스만 대상으로 합니다. 등록된 인증서에 매핑된 SigV4 WebSocket 사용자도 포함됩니다. 일반 MQTT 클라이언트, 브리지 및 다른 인증 모드의 클라이언트는 이 API로 접근할 수 없습니다.

## 연결 조회

`GetConnection`은 관측된 타임스탬프, MQTT Keep Alive, MQTT 5 세션 만료 정보, 그리고 알려진 경우 연결이 끊긴 이유를 반환합니다. 인증서와 클라이언트 ID로 연결된 사물(Thing)을 식별할 수 있을 때만 사물 이름도 반환합니다. 최근 연결이 끊긴 클라이언트는 MQTT 세션 만료와 별개로 30분간 조회할 수 있습니다. 단독 브로커의 네이티브 영속성은 재시작 후 이러한 연결 레코드를 복원하지 않습니다. 클라이언트 ID에 `+` 또는 `#`가 있으면 연결 레코드는 남지만 [MQTT 수명 주기 이벤트](lifecycle-events.md)는 발행되지 않습니다.

소켓 정보를 요청하려면 boto3에 `includeSocketInformation=True`를 전달하세요. 해당 클라이언트 ARN에 대한 로컬 `iot:GetConnection` 권한 항목(grant)에 `"include_socket_information": true`를 추가하세요. 이 플래그가 없는 권한 항목은 기본 응답만 허용합니다. 자격 증명에 `policy_target`이 있으면 연결된 정책도 `iot:GetConnection`을 허용해야 합니다. 권한을 제한하려면 AWS의 `Bool` 조건 `iot:IncludeSocketInformation`을 사용하세요. 요청 파라미터를 생략하면 `false`로 평가합니다. 어느 한쪽 계층이라도 요청을 거부하면 호출은 연결 세부 정보 없이 HTTP 403을 반환합니다.

소켓 정보는 TLS WebSocket을 포함한 디바이스의 직접 TLS 연결에서 브로커가 받아들인 TCP 소켓에서 가져옵니다. 전달 헤더가 주장하는 주소가 아니라 브로커가 관측한 `sourceIp`, `sourcePort`, `targetIp`, `targetPort`를 반환합니다. 확인할 수 없는 필드는 생략합니다. 이 필드는 해당 연결에 속하며 연결이 최근에 끊긴 경우에도 그 기록에서 조회할 수 있지만 새 연결로 이어지지는 않습니다. MQExtended는 AWS VPC 엔드포인트 ID를 관측하지 않으며 `vpcEndpointId`를 반환하지 않습니다.

## 디바이스 연결 해제와 구독 목록 조회

`DeleteConnection`은 지정한 연결을 닫으며, `cleanSession=true`를 설정하지 않는 한 영속 구독과 큐에 쌓인 메시지를 유지합니다. `preventWillMessage=true`를 설정하지 않으면 일반 MQTT 인가에 따라 디바이스의 Will 메시지를 발행합니다. 디바이스의 자격 증명은 취소하지 않습니다.

`ListSubscriptions`는 연결 해제 후에도 유지되는 영속 세션을 조회할 수 있습니다. 페이지 매김 토큰은 해당 연결 에포크에 속하므로 클라이언트가 다시 연결되면 첫 페이지부터 다시 조회하세요.
MQTT QoS 2를 허용하는 리스너에서는 구독 목록에 설정한 값이 그대로 표시됩니다. AWS 구독 QoS 범위가 필요하면 디바이스 리스너의 `max_qos`를 `1`로 설정하세요.

## 직접 메시지 보내기

`SendDirectMessage`는 일치하는 구독 없이 현재 연결된 디바이스에만 메시지를 보내며, 다른 구독자, retained 메시지 스토리지 또는 규칙으로 라우팅하지 않습니다. 수신자는 리스너의 읽기 ACL과 등록된 인증서의 `iot:Receive` 정책을 모두 통과해야 합니다. 외부 MQTT ACL 플러그인을 사용하는 리스너에서는 직접 전달을 지원하지 않습니다. 브로커 제어 토픽과 예약된 AWS MQTT 토픽은 거부합니다. 확인을 요청하지 않으면 성공 응답은 QoS 0 전달 시도가 요청되었다는 뜻일 뿐입니다. `confirmation=true`를 설정하면 QoS 1로 보내고 해당 연결에서 성공을 나타내는 PUBACK을 기다립니다. `timeout`(1~15초, 기본값 5초) 이내에 성공 PUBACK이 관측되지 않으면 API는 HTTP 504를 반환합니다. 이 응답이 디바이스가 패킷을 받지 않았다는 뜻은 아닙니다. 직접 메시지는 이후 연결을 위해 큐에 넣지 않습니다.
송신 자격 증명은 토픽 ARN이 아니라 클라이언트 ARN으로 범위가 제한됩니다. 수신자에게 허용된 예약되지 않은 토픽은 모두 선택할 수 있습니다. 엔드포인트는 AWS IAM의 `iot:Topic` 조건을 구현하지 않습니다.

