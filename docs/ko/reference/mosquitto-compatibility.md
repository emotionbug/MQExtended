# Mosquitto 호환성

기준 구현은 **Mosquitto 2.1.4**(태그 `v2.1.4`)입니다. Mosquitto와 MQTT 사양의 동작이 다르면 MQExtended는 Mosquitto를 따릅니다. MQExtended에 연결하는 클라이언트는 Mosquitto를 기준으로 테스트했기 때문입니다.

여기서는 동작을 비교하며, 설정 문법은 서로 다릅니다. 실제 Mosquitto 바이너리는 자체 `mosquitto.conf`를 사용하지만 MQExtended는 JSON 형식의 [MQExtended 브로커 설정](../operate/configuration.md)을 읽습니다. 비밀번호, ACL, Dynamic Security 정책 파일은 Mosquitto 형식을 그대로 사용하며, MQExtended는 [Mosquitto의 영속화 파일도 가져올 수 있습니다](../install/migrate-from-mosquitto.md#5-상태-이전).

## 표준과 릴리스 범위

[Mosquitto 다운로드 페이지](https://mosquitto.org/download/)에는 2.1.4가 나와 있습니다. [2.0.23 유지보수 릴리스](https://mosquitto.org/blog/2026/11/version-2-1-3-released/)는 이전 계열의 릴리스이며, 더 새로운 브로커 기준 버전이 아닙니다.

| 사양 | 표준 발행 현황 | MQExtended에 적용되는 사항 |
| --- | --- | --- |
| MQTT | [OASIS 발행 목록](https://docs.oasis-open.org/mqtt/mqtt/)에서는 5.1이나 6.0이 아닌 [5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html)을 최신 표준으로 명시합니다. | 브로커는 와이어 프로토콜 레벨 3, 4, 5를 허용합니다. 3.1.1의 경우 [Errata 01을 포함한 문서](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/errata01/os/mqtt-v3.1.1-errata01-os-complete.html)를 사용하세요. [ISO/IEC 20922:2016](https://www.iso.org/standard/69466.html)은 5.0이 아닌 3.1.1을 다룹니다. [3.1](https://mqtt.org/mqtt-specification/)은 이전 프로토콜입니다. |
| MQTT-SN | [1.2](https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=mqtt-sn)가 참조 사양입니다. [2026-11-17자 2.0 문서](https://groups.oasis-open.org/higherlogic/ws/public/document?document_id=73644)는 작업 초안이며 승인된 표준이 아닙니다. | MQTT-SN은 별도의 와이어 프로토콜입니다. 네이티브 MQTT-SN 리스너가 없으므로 MQTT-SN 게이트웨이를 사용하세요. |
| MQTT over WebSocket | MQTT §6은 [RFC 6455](https://www.rfc-editor.org/info/rfc6455/)를 사용합니다. [RFC 8441](https://www.rfc-editor.org/info/rfc8441/)과 [RFC 9220](https://www.rfc-editor.org/info/rfc9220/)은 각각 HTTP/2와 HTTP/3에서 WebSocket 연결을 시작하는 방법을 규정합니다. | WS/WSS 클라이언트는 HTTP/1.1 Upgrade를 사용합니다. 브로커는 HTTP/2나 HTTP/3의 Extended CONNECT 또는 네이티브 QUIC 리스너를 구현하지 않습니다. |
| TLS | [RFC 9846](https://www.rfc-editor.org/info/rfc9846/)이 RFC 8446을 대체하지만, 협상하는 버전은 여전히 TLS 1.3입니다. | MQTT와 WSS 리스너는 TLS 1.2와 1.3을 지원합니다. 모든 RFC 요구 사항을 검사했다는 뜻은 아닙니다. |
| Sparkplug | [Eclipse Sparkplug 3.0](https://sparkplug.eclipse.org/specification/version/3.0/)은 [ISO/IEC 20237:2023](https://www.iso.org/standard/86204.html)입니다. | 선택 사항인 [Sparkplug 인식 플러그인](#플러그인)은 birth 인증서를 발행합니다. 이는 Sparkplug 인증을 받았다는 뜻이 아닙니다. |

MQTT 5를 지원한다고 해서 모든 인증 메커니즘을 지원하는 것은 아닙니다. Authentication Method가 비어 있지 않은 CONNECT에는 CONNACK `0x8C`(Bad Authentication Method)로 응답합니다. 향상된 인증 플러그인은 없습니다. 사용자 이름과 비밀번호 또는 인증서를 사용하는 인증은 가능합니다.

차등 테스트 모음에서 다루는 SDK 시나리오는 [클라이언트 SDK 상호 운용성](../contributing/testing.md#클라이언트-sdk-상호-운용성)을 참고하세요.

## 규칙 추가 또는 변경 방법

1. 동작을 결정하는 Mosquitto 코드를 찾아 읽으세요. 매뉴얼 페이지를 기준으로 삼지 마세요.
2. 해당 동작을 이식하세요. 특이한 동작도 그대로 두세요. 이를 ‘수정’하면 클라이언트가 동작이 달라졌음을 알아챌 수 있습니다.
3. 이식한 코드 옆에 Mosquitto 파일과 함수 이름을 주석으로 남기세요.
4. Mosquitto 자체 산출물을 근거로 동작을 입증하세요. Mosquitto 테스트 모음에서 추출한 사례, Mosquitto 도구의 출력, 실제 바이너리를 사용한 차등 테스트 실행 결과를 사용할 수 있습니다([테스트](../contributing/testing.md#차등-테스트) 참고).

## 규칙 목록

### 토픽 (`mqx-topic` ← `libcommon/topic_common.c`)

- 토픽 이름은 비어 있으면 안 되며 최대 65 535바이트입니다. `+`와 `#`은 사용할 수 없고 `/` 구분자는 최대 200개입니다(`TOPIC_HIERARCHY_LIMIT`).
- `topic_matches_sub`의 매칭 규칙을 따릅니다. `foo/#`는 `foo`와 매칭되고, `+`는 빈 레벨과 매칭되며, `$`로 시작하는 토픽은 `$`로 시작하는 필터와만 매칭됩니다.
- ACL 패턴에서 `%c`와 `%u`는 레벨 전체가 해당 값일 때만 치환합니다. 치환할 값이 없거나 비어 있으면 매칭되지 않습니다.

### 와이어 형식 (`mqx-codec` ← `lib/packet_*.c`, `src/handle_*.c`)

- 모든 MQTT 문자열은 `mosquitto_validate_utf8`을 거칩니다. 잘못된 UTF-8뿐 아니라 NUL, 제어 문자 U+0001–U+001F 및 U+007F–U+009F, 비문자도 거부합니다.
- 길이가 0인 문자열과 바이너리 필드는 없는 것으로 읽습니다(`packet__read_binary`). 빈 사용자 이름은 익명으로 취급하고, 빈 비밀번호는 비밀번호가 없는 것으로 취급합니다.
- 고정 헤더의 예약 플래그는 MQTT 3.1.1에서만 검사합니다. MQTT 3.1(`MQIsdp`) 클라이언트에는 Mosquitto처럼 완화된 규칙을 적용합니다. 예를 들어 사용자 이름이 빠졌다면 사용자 이름 플래그를 무시합니다.
- MQTT 5(`mqx_codec::v5`)는 헤더와 속성의 가변 바이트 정수, 속성 순서와 중복, 패킷별 허용 속성 집합에 대한 Mosquitto의 별도 규칙을 따릅니다(`property__read_all`, `mosquitto_property_check_all`). 어떤 속성이 선언된 속성 길이를 넘어서도 목록 읽기가 끝나지 않습니다. Mosquitto는 패킷의 나머지에서도 속성을 계속 읽으므로 패킷에서 처음 발생한 실패가 응답을 결정합니다.
- Remaining Length는 다섯 번째 바이트에서 거부합니다. 후속 바이트가 있음을 나타내는 바이트를 네 개 받았다면 추가 입력을 기다립니다(`packet__read_single`).

### 인증 (`mqx-auth` ← `plugins/password-file`, `libcommon/password_common.c`)

- 해시는 `$6$`(비밀번호 + 솔트의 SHA-512)와 `$7$`(PBKDF2-HMAC-SHA512)를 지원합니다. 12바이트(Mosquitto 2.0)와 64바이트(2.1) 솔트를 읽을 수 있으며, 해시는 반드시 64바이트여야 합니다.
- Mosquitto는 `strlen`으로 길이를 전달하므로, 첫 NUL 바이트 전까지만 비밀번호를 비교합니다.
- 사용자 이름이 없으면 비밀번호 파일로 판단하지 않고 해당 리스너에 실제로 적용되는 익명 액세스 설정으로 결정합니다. 등록되지 않은 사용자이거나 비밀번호가 틀렸거나 없으면 거부합니다.
- 파일 파싱은 `strtok`과 `mosquitto_fgets`의 동작을 유지합니다. 줄 맨 앞의 `:`은 건너뜁니다. `:`이 없거나 NUL 바이트가 있는 줄은 무시합니다. 줄바꿈 없이 읽기 버퍼를 정확히 채우는 마지막 줄도 무시합니다. 중복 사용자가 있거나 해시를 디코딩할 수 없으면 파일 전체를 거부합니다. 해시의 Base64는 OpenSSL과 같은 방식으로 디코딩합니다. 공백을 건너뛰고 끝의 사용하지 않는 비트는 무시합니다.

### 인가 (`mqx-auth` ← `plugins/acl-file`)

- SUBSCRIBE와 UNSUBSCRIBE는 항상 허용합니다. `read`는 전달하는 메시지마다 검사합니다.
- 첫 `user` 줄 앞의 토픽 줄은 사용자 이름이 없는 클라이언트에만 적용합니다. 해당 `user` 섹션이 없는 사용자 이름에는 패턴만 적용합니다.
- `deny` 항목은 다른 모든 항목보다 먼저 검사합니다. 요청한 접근 권한을 부여하는 첫 번째 일치 항목을 적용합니다.
- `pattern` 줄이 하나라도 있으면 클라이언트 ID나 사용자 이름에 `+` 또는 `#`이 포함된 클라이언트의 모든 접근을 거부합니다.
- 줄은 공백으로만 나눕니다. 탭은 토큰의 일부이며, 들여쓰기 뒤에 오는 `#`은 주석이 아닙니다. NUL 바이트를 포함한 줄에서 파일 읽기가 끝나므로 이후 줄은 무시합니다.

### 플러그인

`plugins` 항목의 `path`는 파일 이름으로 내장 구현을 선택합니다. MQExtended가 해당 경로에서 코드를 로드하지는 않습니다. 루트에 있는 이름 없는 항목은 전역으로 적용합니다. 루트에 있는 이름 있는 항목은 그 이름을 참조하는 리스너에만 적용하고, 리스너의 `plugins` 배열에 있는 플러그인 객체는 해당 리스너에 적용합니다. 플러그인별 문자열 값은 `options`에 넣으세요. Mosquitto의 `plugin_opt_` 또는 `auth_opt_` 접두사는 붙이지 마세요. 선언이나 옵션을 바꾸려면 재시작하세요. JSON 형식은 [MQExtended 브로커 설정](../operate/configuration.md)을 참고하세요.

| 모듈 | 동작 |
| --- | --- |
| `mosquitto_dynamic_security` | [Dynamic Security](../security/dynamic-security.md)를 참고하세요. 정책을 변경한 뒤 JSON 쓰기가 실패해도 적용된 정책은 계속 유효하며, 브로커는 30초 주기로 저장을 재시도합니다. |
| `mosquitto_password_file` | `password_file` 키를 플러그인의 `options`에서 Mosquitto 해시 파일 경로로 설정하세요. |
| `mosquitto_acl_file` | `acl_file` 키를 플러그인의 `options`에서 Mosquitto ACL 파일 경로로 설정하세요. |
| `mosquitto_sparkplug_aware` | `spBv1.0/+/NBIRTH/+` 또는 `spBv1.0/+/DBIRTH/+/+`에 대한 PUBLISH가 허용되면, 브로커가 원래 QoS로 `$sparkplug/certificates/<original topic>`에 복사본을 발행합니다. retained 기능이 켜져 있으면 복사본을 retained 메시지로 저장하며, 빈 페이로드는 저장된 인증서를 지웁니다. 전역 플러그인은 발신 브리지를 통해 들어오는 발행 메시지도 처리합니다. |
| `auth-plug` ([mosquitto-auth-plug](https://github.com/jpmens/mosquitto-auth-plug)), `go-auth` ([mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth)) | [인증 플러그인](../security/auth-plugins.md)에서 로드에 실패하는 백엔드와 시작 시 거부되는 조합을 확인하세요. |

비밀번호 플러그인과 ACL 플러그인을 함께 사용할 수 있습니다. [자동 리로드와 SIGHUP](#의도적-차이) 모두 이 플러그인에 **시작 시 지정한 경로의 파일**을 다시 읽습니다. MQExtended는 콜백을 생략하는 대신 같은 리스너에 서로 다른 비밀번호 파일이나 서로 다른 ACL 파일을 연결하는 설정을 거부합니다. 같은 리스너에 파일 플러그인을 명시하고 Dynamic Security도 함께 쓰는 설정 역시 거부합니다.

리스너마다 Sparkplug 인식 플러그인 인스턴스를 최대 하나만 사용하세요. 접두사를 붙인 토픽이 MQTT 토픽 이름의 제한을 충족하지 못하면 인증서를 발행하지 않습니다.

### 브로커 (`mqx-broker` ← `src/handle_*.c`, `src/subs.c`, `src/database.c`)

- 클라이언트 ID를 인계할 때 이전 세션과 새 세션 중 하나라도 clean session이면 이전 연결의 Will 메시지를 발행합니다. 두 세션 모두 영속 세션이면 이전 Will 메시지를 버립니다(`connect__on_authorised`).
- 느린 링크에서는 큰 PUBLISH를 받는 데 Keep Alive 간격의 1.5배보다 오래 걸릴 수 있습니다. 남은 본문이 1000바이트를 초과하는 동안 새 데이터가 도착하면 타이머가 재설정됩니다(`lib/packet_mosq.c`: `packet__read_single`). 전송이 멈추면 여전히 시간이 초과됩니다.
- `mount_point`는 SUBSCRIBE 필터, PUBLISH 토픽, Will 토픽 앞에 붙지만 UNSUBSCRIBE 필터 앞에는 붙지 않습니다(`handle__unsubscribe`). 구독을 해제하려면 마운트 지점이 붙은 필터를 사용하세요. Will 토픽은 마운트 지점을 붙인 뒤 `$CONTROL/` 여부와 토픽 구문을 검사합니다(`will__read`). Will이 거부되면 CONNACK 없이 연결을 닫습니다.
- 거부된 SUBSCRIBE 필터는 구독을 등록하지 않은 채 MQTT 3.1.1에는 0x80을, MQTT 5에는 0x87을, MQTT 3.1 클라이언트에는 요청한 QoS를 반환합니다(`handle__subscribe`).
- 아직 큐에 있는 패킷 ID를 지정한 PUBREC에는 PUBREL로 응답하며 메시지는 큐에 남겨 둡니다(`handle__pubrec`, `db__message_update_outgoing`).
- SUBSCRIBE와 UNSUBSCRIBE 필터는 한 번에 하나씩 적용합니다. 첫 번째 잘못된 필터 앞에 있던 필터는 브로커가 SUBACK이나 UNSUBACK 없이 연결을 닫은 뒤에도 이미 적용된 구독 또는 구독 해제 상태를 유지합니다(`handle__subscribe`, `handle__unsubscribe`).
- MQTT 3.1에는 23바이트 클라이언트 ID 제한이 없으며, 3.1 클라이언트의 CONNACK `session_present`는 항상 0입니다.
- 이후 메시지가 중복으로 판정되거나 큐가 가득 차서 버려져도 발신 패킷 ID는 소비됩니다(`mosquitto__mid_generate`). 아래 [할당 및 만료 예외](#의도적-차이)는 별도로 적용됩니다.
- `allow_duplicate_messages`를 끄면 v5 이전 수신자에게만 겹치는 필터로 인한 실시간 중복 전달을 억제합니다. MQTT 5에서는 겹치는 필터에 대해 별도로 전달하며, 전달마다 해당 구독의 QoS와 식별자(설정된 경우)를 사용합니다(`src/database.c`: `db__message_insert_outgoing`).
- 연결 로그 줄은 2.1의 프로토콜 번호를 사용합니다. MQTT 3.1은 `p3`, 3.1.1은 `p4`입니다.
- MQTT 5는 같은 핸들러의 v5 분기에 있는 `max_topic_alias`, `max_topic_alias_broker`, `accept_protocol_versions`에 `5`가 포함된 경우, 리스너의 `disable_protocol_v5` 동작을 따릅니다. CONNECT의 프로토콜 이름이 `MQTT` 뒤에 NUL 바이트가 붙은 형태라면 레벨 4와 5에서 허용합니다. 레벨 5에서 `MQIsdp`를 사용하면 레거시 거부 응답 `20 02 00 01`을 받습니다(`handle__connect`의 `strncmp` 비교).
- `"enable_control_api": true`로 설정하면 `$CONTROL/broker/v1`에서 읽기 전용 리스너 및 플러그인 목록을 제공합니다(`src/broker_control.c`). 권한과 SIGHUP 동작은 [모니터링](../operate/monitoring.md#mqtt-브로커-제어-api)을 참고하세요.

### 전송 계층 (`mqx-proxy` ← `src/proxy_v1.c`, `src/proxy_v2.c`; `mqx-ws` ← `lib/net_ws.c`, `src/http_serv.c`)

- PROXY v2 `LOCAL`은 상태 확인용입니다. MQTT를 시작하지 않고 연결을 닫습니다. v1 `UNKNOWN`이면 대신 소켓의 피어 주소를 사용합니다. Mosquitto와 마찬가지로 CRC32C TLV는 무시합니다.
- `enable_proxy_protocol`이 `2`이면 `require_certificate`와 `use_identity_as_username`이 모두 설정된 경우에만 전달된 인증서의 CN을 사용자 이름으로 사용합니다. 이때 CN이 없으면 CONNECT를 잘못된 자격 증명으로 거부합니다. 전달된 CN은 CONNECT 자격 증명을 대체하더라도 여전히 비밀번호 인증을 거칩니다. 리스너가 직접 검증한 인증서만 비밀번호 인증을 건너뜁니다(`proxy_v2.c`, `handle_connect.c`).
- 내장 WebSocket 업그레이드는 모든 요청 경로를 허용하고 `Host`를 요구하지 않으며, 하위 프로토콜 이름이 대소문자를 구분해 `mqtt` 또는 `mqttv3.1`의 접두사와 일치하면 허용합니다. `Origin`이 있으면 `websockets_origin` 항목 중 하나의 접두사여야 합니다. 거부할 때는 응답 없이 연결을 닫습니다. `http_dir` 설정은 받아들이지만 WebSocket 리스너에서 해당 디렉터리를 제공하지는 않습니다.
- 들어오는 WebSocket close 프레임은 무시합니다. 브로커는 연결을 끝낼 때 종료 코드 1000을 보냅니다. 피어가 읽기를 중단하면 연결 종료 과정은 최대 1초만 기다립니다.
- 상호 TLS(mTLS) 리스너에서 `disable_client_cert_date_checks`를 켜면 클라이언트 인증서 체인에서 만료됐거나 아직 유효하지 않은 인증서를 허용합니다. 신뢰, 서명, 클라이언트 용도, CRL 검사는 그대로 적용합니다. 클라이언트 배포에 꼭 필요한 경우가 아니라면 이 옵션을 끈 상태로 두세요. 이 옵션은 브리지나 클러스터 TLS에 영향을 주지 않습니다.
- `"port": 0`과 `unix_socket_path`를 설정한 리스너는 Unix 소켓을 엽니다(`net__socket_listen_unix`). 이에 해당하는 Mosquitto 지시어는 `listener 0 <path>`입니다.

### 브리지 (`mqx-bridge` ← `src/bridge.c`, `src/bridge_topic.c`, `src/handle_connack.c`, `lib/send_publish.c`)

- [JSON `bridges` 배열](../operate/configuration.md)에 발신 브리지를 선언하세요. 브리지 옵션의 동작은 Mosquitto의 `config__read_file_core`를 따르며, 아래의 PSK 및 OCSP 검사도 적용합니다.
- 브리지의 `topics` 패턴, 방향, 접두사는 `bridge__add_topic`과 `remap_topic_in`의 방식으로 다시 매핑합니다. 수신 방향에서는 처음으로 일치하는 항목에서 다시 매핑을 끝냅니다.
- 기본 원격 클라이언트 ID는 `<hostname>.<bridge name>`이고, 로컬 클라이언트 ID는 `local.<hostname>.<bridge name>`입니다(`bridge__new`와 동일). 클러스터에서는 브리지에 첫 클레임을 만들 때 ID를 확정하므로 호스트 이름이 다른 노드가 브리지를 인계받아도 ID는 그대로입니다.
- `try_private`, 알림, 시작 유형, `restart_timeout` 백오프, `round_robin`은 `bridge__connect`, `bridge__on_connect`, `bridge_check`와 동일하게 동작합니다.
- 패킷 쓰기가 설정된 `keepalive_interval` 안에 끝나지 않으면 발신 브리지는 연결을 끊고 일반 재연결 규칙을 따릅니다.
- 지연 시작 브리지는 오프라인 큐에 새 메시지가 추가되어 임곗값에 도달하면 재시도합니다. 큐에 쌓인 메시지가 그대로라면 반복해서 연결을 시도하지 않습니다. 브로커를 종료하면 원격 연결을 `DISCONNECT` 없이 닫아 원격 브로커가 브리지의 Will 메시지를 발행할 수 있게 합니다. 동작 중인 브리지의 설정을 바꿀 때는 여전히 `DISCONNECT`를 보냅니다.
- `lib/send_publish.c`와 마찬가지로 발신 브리지의 크기 검사는 제한을 넘는 PUBLISH 패킷을 버리되, 구독 설정이나 QoS 제어 패킷을 막지는 않습니다. 제어 패킷은 원격 브로커가 알린 MQTT 5 Maximum Packet Size를 넘지 않도록 하세요.
- 클러스터에서 각 브리지는 정확히 한 노드에서 실행됩니다. [데이터 모델](../internals/data-model.md#규칙)을 참고하세요.
- 발신 TLS 1.2 PSK에는 `bridge_identity`와 `bridge_psk`를 함께 사용하세요. 키는 `0x` 없이 16진수로 지정하세요. 같은 브리지에서 PSK를 인증서 설정이나 OCSP와 함께 사용하지 마세요.
- 브리지 TLS는 Mosquitto 설정으로 OpenSSL을 사용합니다(`net__init_ssl_ctx`, `tls__set_verify_hostname`). `bridge_ciphers`는 OpenSSL 암호 스위트 문자열을 받으며 생략하면 OpenSSL의 기본 목록을 사용합니다. 어느 경우든 목록 끝에 `:!aNULL:!eNULL`을 붙입니다. 호스트 이름 검사는 OpenSSL 기본값을 따르므로 DNS SAN이 없는 인증서는 주체 CN을 기준으로 매칭하고, 부분 와일드카드도 허용합니다. `bridge_tls_use_os_certs`는 OpenSSL의 기본 신뢰 저장 위치를 로드합니다.
- `db__message_insert_outgoing`과 같이 브리지는 원격 연결이 열리자마자 메시지를 받기 시작하고 CONNACK 이후에 보냅니다. `local_cleansession`을 `true`로 설정하면 브리지가 연결되지 않은 동안 발행된 메시지만 버립니다.
- `bridge_require_ocsp`를 켜려면 `bridge_cafile`, `bridge_capath`, `bridge_tls_use_os_certs` 중 하나로 인증서 신뢰를 설정해야 합니다. 브리지는 검증된 서버 최종 인증서에 대해 상태가 명확히 `GOOD`이고, 해당 인증서의 발급자 또는 위임된 응답자가 서명했으며, 현재 시각이 유효 기간에 포함되는 응답만 받아들입니다. OCSP 응답을 직접 가져오지는 않습니다. `bridge_insecure`를 켜면 호스트 이름 검증만 건너뜁니다.

## 기본값

MQExtended는 별도 관리 없이 운영되는 브로커에 저장되는 상태의 양을 제한합니다. 마지막 열은 가능한 경우 Mosquitto의 동작을 되살리는 JSON 설정을 보여 줍니다. Mosquitto에는 `retain_max_age`나 `auto_recover` 설정이 없으며, `"never"`도 `persistent_client_expiration`의 값으로 인식하지 않습니다.

| 설정 | Mosquitto 기본값 | MQExtended 기본값 | MQExtended에서 Mosquitto 동작 사용 |
| --- | --- | --- | --- |
| `max_queued_messages` | 1000 | 1000 | |
| `max_inflight_messages` | 20 | 20 | |
| `queue_qos0_messages` | false | false | |
| `message_size_limit` | 0(프로토콜 최댓값) | 0 | |
| 익명 액세스 | 리스너를 하나라도 설정하면 false | 동일(루트의 `allow_anonymous` 또는 리스너별 `listener_allow_anonymous`) | |
| `persistent_client_expiration` | never | 30일: 더 오래 오프라인 상태였던 영속 세션은 구독 및 큐에 쌓인 메시지와 함께 제거합니다. | `"persistent_client_expiration": "never"` |
| `max_queued_bytes` | 0(제한 없음) | 클라이언트당 16 MiB. 이후 메시지는 큐가 가득 찼을 때와 같이 버립니다. | `"max_queued_bytes": 0` |
| `retain_expiry_interval` | 꺼짐 | 60분: MQTT 5 만료 시각이 지난 retained 메시지를 메모리와 스토리지에서 제거합니다. | 주기적 정리를 꺼도 재생 시 만료 검사는 계속합니다. 아래 retained 토픽 차이를 참고하세요. |
| 메시지 수명 | 브로커 전체에 적용되는 상한 없음 | 발행 후 90일. 일부 retained `$SYS/` 값은 아래와 같이 갱신합니다. | 해제할 수 없음 |
| `retain_max_age` | 교체하거나 지우거나 만료될 때까지 유지 | 90일. 값을 줄이면 retained 메시지 재생 기간을 더 짧게 제한합니다. | `"retain_max_age": "never"` 또는 `"retain_max_age": 0`은 이 추가 제한만 해제합니다. |
| `auto_recover` | 해당 옵션 없음 | 단독 모드에서 true이며, 클러스터에서는 `cluster.peers`에 이 노드가 포함될 때 true입니다. 영속화에 대해서는 [자동 복구](../operate/cluster.md#자동-복구)와 [의도적 차이](#의도적-차이)를 참고하세요. | `"auto_recover": false` |

클라이언트가 연결된 동안 `.mqx`에 저장하는 세션의 경우 MQExtended는 저장 시각을 기준으로 `persistent_client_expiration`을 적용해 만료 시각을 계산합니다. Mosquitto의 자동 저장 로직은 이러한 세션에 서버 제한을 적용하지 않습니다. 이로 인해 연결 중인 세션이 만료되지는 않습니다. 장애가 나면 마지막 저장 시각은 실제 연결 해제 시각보다 앞설 수 있으며, 그때 저장한 만료 시각을 판단할 때는 다운타임도 계산에 넣습니다. 이미 오프라인인 세션은 기존 만료 시각을 유지하며, 만료 시각이 없었다면 계속 무기한 유지합니다. 재시작해도 자체 형식의 스냅샷에서 만료 시간을 새로 계산하지 않습니다. [Mosquitto 상태 가져오기](../install/migrate-from-mosquitto.md#5-상태-이전) 동작은 바뀌지 않으며, 발신 브리지의 로컬 세션에도 이 제한을 적용하지 않습니다.

더 빠른 만료 시각을 적용합니다. 예를 들어 만료 기간이 1일인 MQTT 5 메시지는 최대 1일, 만료 기간이 1년이거나 없는 메시지는 최대 90일 동안 유지합니다. 재연결, QoS 재시도, 브로커 재시작은 저장된 메시지의 수명을 갱신하지 않습니다. 새로 발행한 메시지가 retained 값을 교체하면 수명을 새로 계산합니다. 일반 retained 설정값을 계속 사용할 수 있어야 한다면 만료되기 전에 다시 발행하세요.

retained `$SYS/` 값에 MQTT 5 만료가 없고, 브로커가 생성했거나 발행자에게 여전히 세션이 있다면 브로커는 그 값을 기존 위치에서 갱신합니다. 브리지의 연결 상태 토픽이 그 예입니다. 큐에 쌓인 복사본은 원래 만료 시각을 유지하며, 발행한 클라이언트의 세션이 사라진 `$SYS/` 값은 여전히 만료됩니다.

세션 만료는 독립적입니다. 구독자 세션이 오프라인 상태로 30일이 지나 만료되면 큐도 제거합니다. 세션이 유지되면 큐에 쌓인 각 메시지는 원래 만료 시각을 유지합니다. 예를 들어 `"retain_max_age": "30d"`를 사용하면 일반 큐를 바꾸지 않고 retained 메시지 재생 기간을 단축할 수 있습니다. 만료 시각에 도달하면 전달을 중단합니다. 주기적 정리는 사용되지 않는 페이로드를 해제하며, 스냅샷과 WAL 압축 정리는 별도로 디스크 공간을 회수합니다.

`queue_qos0_messages`가 켜져 있으면 큐에 쌓인 QoS 0 메시지도 QoS 1, 2와 마찬가지로 `max_queued_messages`와 `max_queued_bytes` 제한에 포함됩니다. Mosquitto는 QoS 1과 2만 셉니다(`database.c: db__ready_for_queue`). 따라서 Mosquitto에서 QoS 0만 받는 오프라인 클라이언트의 큐에는 제한 없이 메시지가 쌓일 수 있습니다.

## 의도적 차이

| 차이 | 관찰되는 동작 |
| --- | --- |
| `$argon2id$` 해시를 거부합니다. | Mosquitto 2.1.4도 기본적으로 `WITH_ARGON2` 없이 빌드하므로 같은 해시를 거부합니다. |
| `password_file` / `acl_file`의 UTF-8이 아닌 항목은 바이트 단위로 매칭하지 않고 그대로 두거나 버립니다. | MQTT 사용자 이름과 토픽은 유효한 UTF-8인지 검사하므로 이런 항목과 매칭될 수 없습니다. |
| 1024바이트를 초과하고 형식도 잘못된 해시 필드의 Base64는 다르게 디코딩될 수 있습니다. | OpenSSL의 Base64 BIO는 1024바이트 단위로 읽습니다. Mosquitto가 쓰는 값은 이 정도로 길지 않습니다. |
| 수락한 TCP 연결에는 커널 keepalive를 사용합니다. | Linux에서는 300초간 유휴 상태가 이어지면 커널이 30초 간격으로 최대 3회의 확인 패킷을 보냅니다. MQTT Keep Alive가 0이어도 사라진 피어를 감지합니다. MQTT Keep Alive 동작 시간은 바뀌지 않습니다. Unix 소켓에는 커널 keepalive를 적용하지 않습니다. |
| 거부된 CONNECT가 연결 수락 슬롯을 무기한 점유할 수 없습니다. | 브로커가 거부 CONNACK을 30초 안에 다 쓰지 못하면 연결을 닫고 슬롯을 해제합니다. |
| retained 메시지가 만료되면 비어 있는 토픽 레벨을 제거합니다. 없는 값을 지울 때는 레벨을 만들지 않습니다(`retain.c`: `retain__expire`, `retain__store`). | MQTT 5 만료, 브로커의 메시지 수명, `retain_max_age`에 적용합니다. 만료로 분기가 제거된 토픽에 다시 발행하면 재생 순서에서 같은 부모 아래에 남은 다른 토픽 뒤에 놓입니다. Mosquitto에서는 이전 위치가 유지됩니다. 만료로 `$root`의 하위 토픽이 모두 제거되면 `$root/#`는 `$root`의 retained 메시지를 재생하지 않습니다. Mosquitto에서는 만료 이후에도 재생하지만, 하위 토픽을 명시적으로 지우면 재생하지 않습니다. |
| 남은 구독이 없고 `$SYS`가 아닌 달러 기호 루트 아래에서 존재하지 않는 비공유 MQTT 5 UNSUBSCRIBE 필터는 루트가 처음부터 없었던 것처럼 처리합니다(`subs.c`: `sub__remove`). | 이 필터가 허용된 경우, 첫 번째 필터라면 `0x00`을 반환하고 그 외에는 바로 앞 필터의 이유 코드를 반환합니다. 루트를 유지하는 Mosquitto가 반환하는 `0x11`과 다릅니다. |
| 발신 패킷 ID를 할당할 때는 전송 중(in-flight) 전달, 큐에 쌓인 전달, 브리지 제어 패킷 등 세션에서 사용 중인 ID를 건너뜁니다. | ID 65,535개가 모두 사용 중이면 큐가 가득 찼을 때와 같이 새 QoS 1 또는 2 전달을 버립니다. PUBACK 또는 PUBREC을 기다리는 PUBLISH가 만료되면 확인 응답을 받거나 재연결할 때까지 ID와 전송 중(in-flight) 슬롯을 유지합니다. QoS 2 교환이 이미 PUBREL에 도달했다면 영속 세션으로 재연결한 뒤에도 교환을 완료합니다. |
| `$SYS/broker/heap/*`를 발행하지 않습니다. | Mosquitto도 메모리 추적 기능을 포함한 빌드에서만 이를 발행하므로 클라이언트는 이 값을 전제로 동작하면 안 됩니다. |
| 영속화 데이터는 `<persistence_file>.mqx`에 쓰며 `mosquitto.db`에는 쓰지 않습니다. | [Mosquitto에서 마이그레이션](../install/migrate-from-mosquitto.md#5-상태-이전)할 때 Mosquitto 파일을 한 번 읽고 롤백에 사용할 수 있도록 그대로 둡니다. 장애 이후의 만료는 [기본값](#기본값)을 참고하세요. |
| 형식을 식별할 수 있는 평문 데이터베이스가 손상되면 브로커를 종료하는 대신 빈 상태로 시작할 수 있습니다. | `auto_recover`는 기본적으로 켜져 있습니다. Mosquitto가 종료 상태 1로 끝나는 경우에도 MQExtended는 손상된 평문 데이터베이스를 `<file>.discarded`로 옮긴 뒤 빈 상태로 시작할 수 있습니다. 알 수 없는 자체 형식, 비어 있는 자체 형식 이미지, 암호화된 저장소의 인증 실패는 자동 폐기 대상이 아닙니다. `"auto_recover": false`이면 읽을 수 없는 파일, 심볼릭 링크, 일반 파일이 아닌 파일, 손상된 파일, 빈 `.mqx` 파일은 브로커를 종료 상태 1로 중단시킵니다. 이전 형식의 `mosquitto.db`가 비어 있으면 두 브로커 모두 빈 상태로 시작합니다. 자동 복구는 일반 파일이 아닌 경로를 그대로 두고 자체 형식 스냅샷을 쓸 수 없으면 이후 저장 시 재시도합니다. 이미 유효한 파일로 바뀌었다면 덮어쓰지 않습니다. 파일 시스템 접근 오류는 손상의 증거가 아닙니다. |
| [클러스터 스토리지 공간 부족](../operate/cluster.md#스토리지와-상태-증가) 시 새 내구성 상태를 제한합니다. | Mosquitto는 영속화 쓰기에 실패하는 동안에도 새 상태를 받습니다. MQExtended는 실시간 트래픽을 계속 처리하지만, 공간이 확보될 때까지 비어 있지 않은 retained 발행 메시지를 저장하지 않고 새 오프라인 전달을 버리며 새 영속 세션을 거부합니다. |
| MQTT 및 HTTPS 리스너의 TLS 파일은 10초마다 확인하여 자동으로 리로드합니다. | 두 리스너 모두 변경된 `certfile`과 `keyfile`을 리로드합니다. MQTT는 `cafile`, `capath`(교체된 해시 기반 CA 링크의 대상 포함), `crlfile`도 리로드하지만 HTTPS는 인증서와 키만 사용합니다. 리로드가 실패하면 동작 중인 TLS 컨텍스트를 유지하고 재시도합니다. 새 TLS 연결은 교체된 컨텍스트를 사용하며, 기존 연결은 열린 채로 유지됩니다. SIGHUP은 여전히 리로드를 즉시 시도합니다. |
| 비밀번호 파일과 ACL 파일은 10초 간격으로 두 번 확인했을 때 변경되지 않았으면 자동으로 리로드합니다. | Unix에서는 내용이 그대로여도 권한이나 소유권을 바로잡으면 리로드합니다. 파일을 읽거나 파싱할 수 없으면 브로커는 오류를 기록하고 이전 정책을 유지합니다. 클러스터에서 연결을 처리할 수 있는 리스 없이 로드한 정책은 리스가 복구되면 등록합니다. Mosquitto와 마찬가지로 SIGHUP은 즉시 리로드하며 보안 초기화가 실패하면 브로커를 중단합니다. |
| Helm 차트가 [구버전 voter(투표 멤버) Pod를 자동으로 롤링 교체합니다](../install/kubernetes.md#재시작과-업그레이드). | Kubernetes는 한 번에 브로커 하나를 교체합니다. 교체된 Pod에 연결돼 있던 클라이언트는 다시 연결하며, voter가 세 개라면 Raft 과반을 유지합니다. |
| Unix 리스너는 소켓이 아닌 경로 또는 여전히 연결을 받는 소켓을 거부합니다. | 경로를 잘못 입력해도 기존 파일을 대체하거나 실행 중인 리스너에서 클라이언트의 연결을 끊지 않습니다. 더 이상 연결을 받지 않는 소켓은 여전히 회수합니다. 서비스가 소유한 디렉터리를 사용하고 동시에 시작하지 마세요. 경로 이름 검사는 동시 디렉터리 변경을 막는 잠금이 아닙니다. |
| `log_timestamp_format`은 libc `strftime`이 아닌 Chrono로 형식을 지정합니다. | 표준 변환은 동일하며, libc 고유 확장만 다릅니다. |
| `log_dest`의 파일 항목(`{"file": "path"}`)은 64 MiB에서 로테이션합니다. 시스템 시계가 뒤로 움직여도 로테이션 순서대로 `<file>.<UTC time>` 아카이브 4개를 유지합니다. | 로테이션이나 오래된 파일 정리에 실패하면 현재 로그 파일이 임곗값에 도달한 뒤에는 더 커지지 않습니다. 브로커는 일정 시간이 지난 뒤 새로운 로그가 출력될 때 재시도하고, 다른 출력 대상에는 계속 로그를 보냅니다. `"log_file_max_size": 0`을 설정하면 하나의 파일에 계속 추가하는 Mosquitto 동작으로 돌아갑니다. 외부 로그 로테이션도 계속 사용할 수 있으며, 브로커는 외부 로테이션이 만든 파일을 정리하지 않습니다. |
| `log_dest`의 `"dlt"` 항목은 아무것도 기록하지 않으며 `"syslog"`는 콘솔로 대체 출력하지 않습니다. | Syslog는 `/dev/log`로 로그를 보내고 소켓이 가득 차면 대기하지 않고 로그 줄을 버립니다. `/dev/log`를 사용할 수 없는 동안에는 로그 줄을 버리고, 이후 새 로그가 출력될 때 초당 최대 한 번 재시도합니다. 로그를 `"stdout"` 또는 `"stderr"`로 보내려면 프로세스 감독자가 계속 읽어가도록 하세요. |
| Dynamic Security 정책 파일이 유효하지 않으면 브로커를 중단합니다. | Mosquitto는 빈 정책으로 실행합니다. 같은 파일을 안전하게 처리하기 위해 MQExtended는 시작을 거부합니다([Dynamic Security](../security/dynamic-security.md#c-플러그인과의-차이)). |
| 브리지 재연결 지연은 Mosquitto의 이벤트 루프 지터 없이 `restart_timeout`을 따릅니다. | 원격 브로커가 보는 연결 순서는 같고 정확한 재시도 시점만 다릅니다. |
| `max_inflight_messages`가 `0`이면 MQTT 5 발신 브리지는 Receive Maximum을 65,535로 알립니다. | Mosquitto는 0을 보내지만 MQTT 5 브로커는 이를 프로토콜 오류로 거부하므로 그 브리지는 연결되지 않습니다. |
| 브리지 TLS는 `bridge_ciphers`에 `:!aNULL:!eNULL`을 추가하며, PSK 브리지의 기본값은 `PSK:!aNULL:!eNULL`입니다. | 인증을 사용하지 않는 암호 스위트는 협상하지 않습니다. 다른 암호 스위트를 하나도 제시하지 않는 원격 브로커만 거부합니다. |
| TLS 리스너에서 PROXY v1 헤더는 TLS 핸드셰이크 전에 읽습니다. | Mosquitto 2.1.4는 TLS 1.2나 1.3에서 두 순서 모두 허용하지 않으므로, 동작하는 Mosquitto 설정에는 이 순서에 의존하는 경우가 없습니다. |
| 여러 TCP 읽기에 걸쳐 나뉘어 들어오는 PROXY 헤더를 재조립합니다. | Mosquitto는 이런 연결을 닫습니다. 헤더가 한꺼번에 들어오면 같은 방식으로 처리합니다. |
| 발신 WebSocket 프레임은 항상 바이너리입니다. | Mosquitto의 송신 opcode는 일부만 읽은 수신 프레임의 opcode를 따를 수 있습니다. 클라이언트는 바이너리 MQTT 프레임을 받아들입니다. |

## 지원하지 않는 지시어

다음은 MQExtended의 [MQExtended 브로커 설정](../operate/configuration.md) JSON 형식에서 대응하는 기능을 지원하지 않는 **Mosquitto 기준 구현의 지시어나 값**입니다. JSON 파일에 복사하지 마세요. MQExtended는 알 수 없는 설정과 지원하지 않는 값을 조용히 무시하는 대신 거부합니다.

| Mosquitto 지시어 또는 값 | 대응하는 기능을 지원하지 않는 이유 |
| --- | --- |
| `psk_file`, `psk_hint` | 수신 TLS-PSK는 설정된 ID 힌트를 전송해야 합니다. 안전한 OpenSSL 바인딩은 서버 콜백을 노출하지만 힌트를 설정하는 기능은 노출하지 않습니다. 발신 브리지 PSK는 지원합니다. |
| `tls_engine`, `tls_engine_kpass_sha1`, `tls_keyform engine` | 레거시 OpenSSL ENGINE 개인 키나 엔진 PIN 제어를 지원하는 공급자가 없습니다. 브로커는 PEM 키로 대체하지 않습니다. |
| [지원하는 플러그인](#플러그인) 목록에 없는 라이브러리에 대한 `plugin`, `auth_plugin`, `plugin_load` | 임의의 Mosquitto C 플러그인 ABI를 로드하지 않습니다. |
| 0보다 큰 `memory_limit` | Mosquitto가 할당량을 추적해 제한을 넘는 개별 할당을 실패시키는 방식에 대응하는 프로세스 전체 제한이 없습니다. 주소 공간 제한이나 systemd의 `MemoryMax`는 개별 작업을 거부하는 대신 프로세스를 종료시킬 수 있습니다. |
