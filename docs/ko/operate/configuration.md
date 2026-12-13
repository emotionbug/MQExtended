# 브로커 설정

`mqextended -c FILE`에 UTF-8 JSON 객체를 전달합니다. `mosquitto.conf`는 읽지 않습니다. [DB 연결](cluster.md) 또는 [DB 없이 실행](../../../README.ko.md#db-없이-실행해-보기) 예제에서 시작하세요.

[명령행](#명령행) · [최상위 설정](#최상위-설정) · [DB](#db) · [클라이언트 접근 제어](#클라이언트-접근-제어) · [리스너](#리스너) · [플러그인](#플러그인) · [브리지](#브리지) · [다시 읽기와 재시작](#다시-읽기와-재시작)

## 명령행

| 명령 또는 옵션 | 동작 |
| --- | --- |
| `mqextended -c FILE` | 설정 파일 하나를 읽고 시작합니다. 추가 파일은 `include_dir`에 둡니다. |
| `mqextended --test-config -c FILE` | 브로커 설정, DB 연결 파일과 지정한 IoT 설정을 검사합니다. 포트를 열거나 SQL에 로그인하거나 MQTT 비밀번호·ACL 파일을 검사하지 않습니다. |
| `mqextended --print-schema ENGINE` | 설정 파일 없이 [SQL](../reference/database.md)을 출력합니다. |
| `mqextended --check-schema -c FILE` | 브로커 계정으로 접속해 설치된 스키마를 확인합니다. DDL은 실행하지 않습니다. |
| `mqextended --version`, `mqextended --help` | 빌드 버전 또는 사용법을 표시합니다. |
| `-p PORT` | 로컬 MQTT 포트를 선택합니다. 여러 번 쓸 수 있지만 명시한 리스너를 덮어쓰지는 않습니다. |
| `-v`, `-q` | 상세 또는 최소 로그를 선택합니다. `-q`가 우선입니다. |
| `-d` | Unix 데몬으로 실행합니다. systemd와 컨테이너에서는 쓰지 마세요. |

스키마 명령은 각각 따로 실행합니다. `--check-schema`는 SQL 모드 전용입니다. 설정 검사를 통과해도 실제 브로커 동작을 확인해야 합니다.

## 파일 형식

키는 대소문자를 구분합니다. `"true"`나 `"1883"` 같은 문자열 대신 JSON 불리언과 정수를 쓰세요. 예외로 플러그인 `options`의 값은 문자열입니다. 쓰지 않는 항목은 생략합니다. 주석, 마지막 항목 뒤의 쉼표, 중복 키와 `null`은 허용하지 않습니다.

로컬 개발 예제입니다.

```json
{
  "standalone": true,
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ],
  "log_dest": ["stderr"],
  "log_type": ["error", "warning", "notice", "information"]
}
```

빈 객체 `{}`는 단독 모드가 아니라 **SQL**을 선택합니다. 전체 설정에 리스너가 없으면 로컬 MQTT 1883과 HTTP 9883을 엽니다. 하나라도 직접 지정하면 두 기본 리스너가 모두 사라집니다. 이때 `host`를 생략하면 외부에서도 접속할 수 있습니다.

`include_dir`을 포함한 상대 경로는 JSON 폴더가 아니라 **프로세스 작업 디렉터리**를 기준으로 합니다. 제공한 서비스의 작업 디렉터리는 `/var/lib/mqextended`입니다. 서비스에서는 절대 경로를 권장합니다.

## 최상위 설정

[리스너](#리스너), [플러그인](#플러그인), [브리지](#브리지)는 배열입니다. 장기 세션과 오프라인 큐는 특히 [Mosquitto와 다른 기본값](../reference/mosquitto-compatibility.md#기본값)을 확인하세요.

| 키 | 값과 의미 |
| --- | --- |
| `user`, `pid_file` | 사용자 이름 또는 파일 경로 문자열입니다. |
| `per_listener_settings` | 불리언이며 기본값은 `false`입니다. 내장 자격 증명과 길이가 0인 클라이언트 ID에 대한 정책을 루트에서 설정할지 리스너별로 설정할지 지정합니다. |
| `allow_anonymous`, `allow_zero_length_clientid`, `auto_id_prefix`, `password_file`, `acl_file` | `per_listener_settings`가 꺼져 있을 때 전역 정책을 설정합니다. 처음 두 키는 불리언이며 나머지는 문자열입니다. 아래의 리스너 보안 설명을 참고하세요. |
| `include_dir` | 주 설정에 한 번만 쓸 수 있는 디렉터리 경로입니다. [파일 추가](#파일-추가) 참고. |
| `aws_iot_config` | [AWS IoT 설정](../aws-iot/endpoint.md) 경로. 생략하면 꺼집니다. RDS 인증과는 별개입니다. |
| `enable_control_api` | [MQTT 제어 API](monitoring.md#mqtt-브로커-제어-api)를 켭니다. HTTP 리스너를 열지 않습니다. |
| `sys_interval` | `$SYS` 갱신 주기(초, 0–65535). 0이면 끕니다. |

### 용량과 전달 제한

| 키 | 값과 의미 |
| --- | --- |
| `global_max_clients` | 오프라인 포함 세션 100,000개. 한도에서도 기존 ID로 재접속할 수 있습니다. |
| `global_max_connections`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes` | 전체 연결 수, 클라이언트별 전송 중인 바이트, 대기 건수 및 바이트 한도. 대기 큐 기본값은 클라이언트당 1,000건, 16 MiB입니다. |
| `max_subscriptions_per_client`, `global_max_subscriptions` | 세션당 필터 1,024개, 전체 1,000,000개. 이미 있는 필터 교체는 추가로 세지 않습니다. 공유 구독은 멤버별로 셉니다. |
| `global_max_retained_messages`, `global_max_retained_bytes` | Retained 토픽 100,000개, 본문 256 MiB. 한도에 도달해도 빈 Retained 발행으로 지울 수 있습니다. |
| `global_max_queued_messages`, `global_max_queued_bytes` | 전체 1,000,000건, 본문 1 GiB. 전송 중, 수신 QoS 2, ACL 판정 대기를 포함합니다. 같은 메시지도 구독자마다 따로 셉니다. |
| `max_journal_bytes` | SQL 전용. 커밋된 저널이 256 MiB에 도달하면 신규 작업을 중단하고 한도의 75% 미만에서 재개합니다. 1초마다 측정하므로 디스크 사용량을 정확히 제한하지는 않습니다. |
| `memory_high_watermark` | Linux에서 신규 MQTT 작업을 거부할 프로세스 RSS(바이트). 기본 0(끔). 재시작이 필요합니다. |
| `max_inflight_messages`, `max_keepalive` | 전송 중 메시지 수는 최대 65535이며 65535 또는 0 이하면 무제한입니다. keepalive는 0–65535초입니다. |
| `max_packet_size`, `message_size_limit` | 바이트 단위, 각각 최소 20과 0–268435455. `max_packet_size`를 권장합니다. |
| `persistent_client_expiration`, `retain_max_age` | 기본 `"30d"`, `"90d"`. 단위는 `s`, `h`, `d`, `w`, `m`(30일), `y`(365일)입니다. `"never"`로 해당 제한을 끕니다. `retain_max_age`에는 `0`, `"0"`도 가능합니다. |
| `retain_expiry_interval` | Retained 정리 간격(분). 최소 1, 기본 60, 상한 10,000,000입니다. |
| `queue_qos0_messages`, `retain_available`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `check_retain_source`, `set_tcp_nodelay`, `enable_control_api` | 불리언입니다. `allow_duplicate_messages`는 이미 사용이 권장되지 않습니다. |
| `clientid_prefixes` | 문자열입니다. 이미 사용이 권장되지 않습니다. |
| `packet_buffer_size`, `websockets_headers_size` | 같은 설정의 별칭이며 0–65535 범위의 정수 바이트 수입니다. 두 키를 함께 설정하지 마세요. |

`m`은 분이 아닌 **개월**입니다. `retain_max_age`를 `"never"`로 설정해도 [메시지 수명 90일](../reference/mosquitto-compatibility.md#기본값)은 남습니다.

세션, 구독, Retained, 큐와 저널의 개수나 바이트 제한은 `0`으로 해제합니다. 여유가 없으면 새 세션·필터는 거부하고 큐 한도를 넘는 새 전달 건은 버립니다. 다른 클라이언트의 메시지를 밀어내지는 않습니다. Retained 교체가 한도를 넘으면 기존 값을 유지합니다.

예를 들어 `"retain_max_age": "7d", "retain_expiry_interval": 15`이면 7일 후부터 재전달하지 않고 15분마다 만료 토픽을 정리합니다. MQTT 5 만료가 더 빠르면 그 시점이 우선입니다. 어떤 전달 건이나 Retained 토픽도 참조하지 않는 본문을 삭제합니다. DB 파일 크기가 즉시 줄어드는 것은 아닙니다.

저널이 차면 [준비 상태](monitoring.md#http-api)가 실패합니다. 새 연결·발행·구독만 중단하고 응답, 연결 종료와 정리는 계속합니다. 느린 브로커나 멈춘 DB 트랜잭션을 확인하세요. 저널을 직접 삭제하면 안 됩니다.

### 저장 방식

| 키 | 값과 의미 |
| --- | --- |
| `shared_database` | [DB 설정](#db). 기본 PostgreSQL, 노드 1, `/etc/mqextended/database.conf`. |
| `standalone` | 기본 `false`. DB 없이 실행하려면 `true`로 지정하고 `shared_database`는 제거합니다. |
| `persistence`, `retained_persistence` | 같은 불리언 설정. 기본 `false`. 단독 모드에서 로컬 저장을 켭니다. |
| `persistence_file`, `persistence_location` | 기본 파일 이름(`mosquitto.db`)과 디렉터리. 단독 모드는 `.mqx`를 붙여 저장합니다. SQL은 [Mosquitto 가져오기](../install/migrate-from-mosquitto.md#5-데이터-이전)에만 씁니다. |
| `storage_kms` | 단독 로컬 저장소 [KMS 암호화](storage-encryption.md). |
| `autosave_interval`, `autosave_on_changes` | 로컬 자동 저장 간격(기본 1800초)과 시간 대신 변경 건수로 셀지 여부(기본 `false`). |
| `auto_recover` | 단독 모드 전용(기본 `true`). [손상 파일 처리](backup-and-restore.md#저장-실패와-파일-손상)를 확인하세요. SQL은 키를 생략합니다. |

### 로그

| 키 | 값과 의미 |
| --- | --- |
| `log_dest` | `"stderr"`, `"stdout"`, `"syslog"`, `"topic"`, `"dlt"`, `"none"` 또는 `{"file":"/path/to/broker.log"}`를 담는 배열입니다. 파일은 최대 하나만 설정할 수 있습니다. 기본값은 `stderr`와 `dlt`입니다. |
| `log_type` | `"error"`, `"warning"`, `"notice"`, `"information"`, `"debug"`, `"subscribe"`, `"unsubscribe"`, `"internal"`, `"websockets"`, `"all"`, `"none"` 중에서 선택한 값을 담는 배열입니다. 기본값은 처음 네 값입니다. |
| `log_facility`, `log_file_max_size` | 정수입니다. `log_facility`는 syslog `local0`–`local7`에 해당하는 0–7입니다(생략하면 `daemon`을 사용합니다). `log_file_max_size`는 로그 파일을 순환시키는 바이트 단위 기준값입니다(기본값 64 MiB). 0이면 브로커가 로그 파일을 순환시키지 않습니다. |
| `connection_messages`, `log_timestamp`, `log_timestamp_format` | 처음 두 키는 불리언입니다. 마지막 키는 선택적 형식 문자열입니다. |

로그 배열에서 `"none"`은 앞서 누적된 항목을 모두 지웁니다. `log_type`의 `"all"`은 모든 범주를 활성화합니다. 처음 선언한 배열이 비어 있으면 해당 기본값을 빈 집합으로 바꿉니다. `memory_limit: 0`은 허용하지만 프로세스 전체의 할당량을 제한하는 양수 값은 지원하지 않습니다. `retry_interval`(정수), `dhparamfile`(경로 문자열, 리스너에도 지정 가능), `websockets_log_level`(정수)은 아무 효과가 없습니다.

### 메모리 사용량 제어

`memory_high_watermark`는 컨테이너나 서비스의 메모리 한도보다 **낮게** 지정하세요. 예를 들어 `402653184`는 384 MiB입니다. 100ms마다 RSS를 측정해 기준에 도달하면 새 MQTT 연결을 거부하고 PUBLISH나 SUBSCRIBE를 보내는 클라이언트 연결을 끊습니다. 다른 클라이언트는 수신 확인, 구독 해제, ping을 계속할 수 있습니다. 준비 경로는 503을 반환하고 생존 확인과 HTTP 진단은 유지합니다. RSS가 기준의 90% 미만이면 재개합니다. 처리 중인 작업, 큐, 다른 브로커의 활동으로 더 늘어날 수 있으니 패킷·큐·연결 한도도 유지하세요.

### 파일 추가

주 설정 파일을 먼저 적용한 다음 `include_dir`의 `.json` 파일을 적용합니다. 파일 이름은 각 바이트를 대소문자 구분 없이 비교하고, 같으면 해당 바이트의 대소문자를 구분해 정렬합니다. 다른 확장자는 무시하며 포함 파일에서 다시 다른 파일을 포함할 수 없습니다. 주 설정 파일과 모든 포함 파일은 일반 파일이어야 하며, 전체 크기는 최대 64 MiB입니다. 리스너, 플러그인, 브리지 배열의 항목은 파일을 처리하는 순서대로 추가합니다. 루트의 스칼라 값은 대부분 나중 파일에서 덮어쓸 수 있지만 `aws_iot_config`, `storage_kms`, `auto_recover`, `shared_database`, `standalone`, 루트의 `auto_id_prefix`, `log_timestamp_format`, `pid_file`, `persistence_file`, `persistence_location`은 각각 한 번만 설정할 수 있습니다. 어느 파일에서든 `per_listener_settings`를 `true`로 설정하면 전체 설정에서 활성화됩니다. 처음 나온 로그 선언은 기본값을 대체하고, 이후 선언은 파일 순서대로 누적됩니다.

## 클라이언트 접근 제어

MQTT 리스너 전체가 비밀번호와 ACL을 공유하는 TLS 예제입니다. [저장 설정](#저장-방식)과 합치세요. 이대로라면 기본 SQL 연결을 씁니다.

```json
{
  "password_file": "/etc/mqextended/password_file",
  "acl_file": "/etc/mqextended/acl_file",
  "listeners": [
    {
      "port": 8883,
      "certfile": "/etc/mqextended/server.crt",
      "keyfile": "/etc/mqextended/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

평문 목록이 아닌 Mosquitto 비밀번호 파일을 사용합니다. **새 파일**은 `mosquitto_passwd -c password_file sensor1`로 만들고 기존 파일에 추가하려면 `-c`를 빼세요. `sensor1`의 ACL 예입니다.

```text
user sensor1
topic write sensors/sensor1/data
topic read sensors/sensor1/commands
```

지정한 경로에 파일을 설치하고 읽기 권한을 제한합니다. 허용·거부되는 발행을 각각 테스트하세요. 리스너별로 정책이 다르면 `per_listener_settings`를 `true`로 지정하고 각 리스너로 인증 경로를 옮깁니다. 실행 중 계정을 변경하려면 [Dynamic Security](../security/dynamic-security.md)를 참고하세요.

## 리스너

`listeners`의 각 객체에는 1–65535 범위의 정수 `port`가 필요합니다. Unix 도메인 소켓을 사용하려면 `port`를 `0`으로 설정하고 `unix_socket_path`를 `host` 대신 지정하세요(Unix 전용). 리스너가 하나뿐이더라도 리스너 옵션은 해당 리스너 객체 안에 둡니다. JSON 객체의 멤버 순서는 설정의 적용 범위에 영향을 주지 않습니다.

| 키 | JSON 값과 의미 |
| --- | --- |
| `host`, `unix_socket_path`, `bind_interface` | 호스트 또는 주소, 소켓 경로, Linux 인터페이스 이름을 나타내는 문자열입니다. |
| `protocol`, `socket_domain` | 문자열입니다. 프로토콜은 `"mqtt"`(기본값), `"websockets"`, `"http_api"` 중 하나입니다. 소켓 도메인은 `"ipv4"` 또는 `"ipv6"`이며 생략하면 둘 다 허용합니다. |
| `max_connections`, `max_qos`, `maximum_qos`, `max_topic_alias`, `max_topic_alias_broker` | 정수입니다. `max_connections`가 0 이하면 무제한입니다. `maximum_qos`는 `max_qos`의 별칭입니다(0–2, 두 키를 함께 사용하지 마세요). 토픽 별칭 제한은 0–65535입니다. |
| `accept_protocol_versions` | `3`(MQTT 3.1), `4`(3.1.1), `5`(5.0) 중에서 선택한 정수의 배열이며 비어 있으면 안 됩니다. 기본값은 세 버전 모두입니다. |
| `mount_point`, `use_username_as_clientid` | 와일드카드 없는 토픽 접두사(문자열)와 사용자 이름을 클라이언트 ID로 매핑할지 정하는 값(불리언)입니다. |
| `listener_allow_anonymous`, `listener_auto_id_prefix` | 리스너의 익명 접근 기본값과 자동 생성 클라이언트 ID 접두사 기본값을 덮어쓰는 불리언과 문자열(최대 50바이트)입니다. 두 보안 모드 모두에서 사용할 수 있습니다. |
| `cafile`, `capath`, `certfile`, `keyfile`, `crlfile` | TLS 경로 문자열입니다. 인증서와 키를 함께 설정하세요. `cafile` 또는 `capath`를 설정하려면 인증서와 개인 키가 모두 필요합니다. |
| `ciphers`, `ciphers_tls1.3`, `tls_version` | TLS 암호 스위트 목록 문자열과 버전입니다. 버전은 `"tlsv1.2"`(기본값, TLS 1.3도 허용) 또는 `"tlsv1.3"`입니다. `tls_keyform`은 `"pem"`만 허용합니다. 리스너의 PSK와 OpenSSL 엔진 설정은 지원하지 않습니다. |
| `require_certificate`, `disable_client_cert_date_checks`, `use_identity_as_username`, `use_subject_as_username` | TLS 클라이언트 인증서 정책 불리언입니다. 신원 매핑은 인증서 주체의 Common Name(CN)을 사용하고, 주체 매핑은 주체를 사용합니다. |
| `websockets_origin`, `http_dir` | 허용하는 WebSocket 오리진 문자열 배열과 정적 콘텐츠가 있는 기존 디렉터리의 경로 문자열입니다. |
| `enable_proxy_protocol`, `proxy_protocol_v2_require_tls` | 정수 `1` 또는 `2`와 불리언입니다. 신뢰할 수 있는 프록시 뒤에서만 활성화하세요. 버전 2는 리스너의 TLS 인증서 및 키 또는 주체를 사용자 이름으로 매핑하는 설정과 함께 사용할 수 없습니다. |
| `aws_iot_certificate` | MQTT 또는 WebSocket 리스너에 AWS IoT 클라이언트 인증서 인증을 활성화하는 불리언(기본값 `false`)입니다. `aws_iot_config`, `certfile`, `keyfile`, 그리고 `cafile`과 `capath` 중 하나가 필요하며 `require_certificate: true`도 설정해야 합니다. PROXY 프로토콜, 사용자 이름 또는 클라이언트 ID 매핑, 마운트 지점과 함께 사용할 수 없습니다. |
| `aws_iot_jitr` | [적시 등록](../aws-iot/certificate-authorities.md#적시-등록) 객체. `sni`에는 DNS 이름, `ca_certificate_id`에는 SHA-256 소문자 16진수 64자리를 씁니다. 직접 TCP MQTT, `aws_iot_certificate`, `capath` 없는 `cafile`, 인증서 날짜 검사가 필요합니다. |
| `aws_iot_websocket` | 서명된 AWS IoT WebSocket 요청을 위한 선택적 호스트 이름 또는 IP 권한부(authority) 문자열입니다. 예: `"iot.example.net:9443"`. 공개 WSS 포트가 기본 포트와 다르면 포트도 포함하세요. `certfile`, `keyfile`, `aws_iot_config`를 설정한 TCP `websockets`가 필요합니다. PROXY 프로토콜, 필수 클라이언트 인증서, AWS IoT 인증서 인증, 사용자 이름 또는 클라이언트 ID 매핑, 마운트 지점과 함께 사용할 수 없습니다. |
| `aws_iot_authorizer` | AWS IoT 사용자 지정 권한 부여자(custom authorizer) 전용 리스너에 사용할 선택적 공개 DNS 권한부 문자열입니다. 예: `"iot.example.net:8883"`. 이름으로 권한 부여자를 고르는 것이 아니라 리스너 모드를 선택합니다. TLS SNI에는 DNS 호스트 이름이 필요합니다(`localhost`는 유효하지만 IP 리터럴은 허용되지 않습니다). TCP `mqtt` 또는 `websockets`에 `certfile`, `keyfile`, `aws_iot_config` 설정이 필요합니다. `aws_iot_websocket`, 클라이언트 인증서 인증, PROXY 프로토콜, 사용자 이름 또는 클라이언트 ID 매핑, 마운트 지점과 함께 사용할 수 없습니다. |
| `aws_iot_domain` | `configuration_name`(AWS IoT 도메인 구성 이름), `domain_name`(DNS 호스트 이름), `server_certificate_arn`(인증서 ARN) 및 선택적인 `security_policy`(TLS 보안 정책 이름)를 담는 선택적 객체입니다. 모두 문자열입니다. `aws_iot_config`가 필요하며, 해당 도메인 구성을 이에 맞는 전용 AWS IoT 인증서 인증 MQTT 리스너 또는 SigV4 WebSocket 리스너와 연결합니다. |
| `plugins` | 플러그인 객체 또는 설정된 플러그인의 이름 문자열을 담는 배열입니다. |

명시적으로 선언한 리스너는 기본적으로 익명 접근을 거부합니다. `per_listener_settings: false`이면 루트의 `allow_anonymous`가 기본값을 정하고 `listener_allow_anonymous`로 덮어쓸 수 있습니다. `per_listener_settings: true`이면 내장 `password_file`, `acl_file`, `allow_zero_length_clientid`, `allow_anonymous`, `auto_id_prefix`를 루트가 아니라 개별 리스너에 설정해야 합니다. 같은 리스너에서 익명 접근이나 클라이언트 ID 접두사를 지정할 때 같은 설정을 나타내는 두 키를 함께 설정하지 마세요. AWS IoT 리스너의 활성화 설정을 변경하려면 재시작해야 합니다.

AWS IoT 도메인 리스너는 `tls_version`을 `"tlsv1.3"`으로 설정하고 `ciphers`와 `ciphers_tls1.3`을 생략해야 합니다. 지원되는 `security_policy`는 `"IoTSecurityPolicy_TLS13_1_3_2022_10"`뿐이며, 생략 시에도 이 값을 사용합니다.

## 플러그인

루트의 `plugins` 배열에서 이름이 없는 플러그인은 전역으로 적용됩니다. 이름이 있는 루트 플러그인을 연결하려면 대상 리스너마다 `plugins` 배열에 해당 이름을 넣으세요. 해당 리스너의 플러그인 배열에 객체를 직접 넣으면 `per_listener_settings`와 관계없이 해당 리스너에만 연결됩니다. 이름이 있는 객체는 다른 리스너에서도 참조할 수 있습니다. 이름은 중복될 수 없습니다. 선언은 파일 순서대로 초기화합니다. 각 파일에서는 루트 항목을 먼저 초기화하고, 그다음 리스너와 플러그인 배열 순서대로 리스너 안의 객체를 초기화합니다. 참조는 플러그인을 어디에 연결할지 정할 뿐 초기화 순서는 바꾸지 않습니다. 포함 파일에 있는 어떤 선언이든 참조할 수 있습니다.

```json
{
  "plugins": [
    {
      "name": "device-auth",
      "path": "/usr/lib/mosquitto_dynamic_security.so",
      "options": {"config_file": "/etc/mqextended/device security.json"}
    }
  ],
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "plugins": ["device-auth"]}
  ]
}
```

`path`는 지원하는 구현을 라이브러리 파일 이름으로 선택하는 문자열입니다. `name`은 선택 사항입니다. `options`는 키(`plugin_opt_` 또는 `auth_opt_` 접두사 제외)를 문자열에 매핑하는 선택적 객체입니다. 예를 들어 플러그인 옵션이 해당 문자열을 기대한다면 `"true"`를 사용하세요. 플러그인 옵션 값은 앞뒤 공백을 제거하지 않고 전달합니다. `deny_special_chars`는 외부 인증 플러그인과 호환되는 구현에 적용되는 불리언이며, 해당 플러그인의 기본값은 `true`입니다. 초기화할 플러그인, 옵션, 리스너 연결은 시작할 때만 설정할 수 있습니다. 인증 또는 ACL 콜백을 안전하게 표현할 수 없는 조합은 브로커가 거부합니다. 플러그인별 설정은 [인증 플러그인](../security/auth-plugins.md)을 참고하세요.

## DB

`shared_database`를 명시하면 `node_id`와 `connection_file`이 필수입니다. [연결 파일과 예제](cluster.md#연결-파일)를 확인하세요.

| 필드 | 값 |
| --- | --- |
| `node_id` | 실행 중인 브로커마다 다른 양의 정수 |
| `connection_file` | JSON과 분리한 연결 정보 파일 경로 |
| `engine` | `postgresql`(기본), `mysql`, `mariadb`, `oracle` |
| `schema_mode` | `auto`(기본)는 기동 때 빠진 SQL을 적용합니다. `manual`은 [DBA가 설치](../reference/database.md#ddl-직접-적용)하며 브로커는 DDL을 실행하지 않습니다. |
| `auth` | `password`(기본), 지원하는 RDS의 `iam`, `secrets_manager` |
| `cafile` | 선택한 CA 묶음 경로. Oracle은 Oracle Net을 사용합니다. |
| `region` | IAM 또는 Secrets Manager용 선택 설정. 기본 SDK 리전. 비밀번호 방식에서는 생략합니다. |
| `secret_id` | Secrets Manager만 필수입니다. [AWS 설정](cluster.md#aws) 참고. |
| `import_mosquitto` | 기본 `false`. [처음 가져오는 브로커](../install/migrate-from-mosquitto.md#5-데이터-이전)에서만 켭니다. |

### 공유 설정

처음 시작한 SQL 브로커는 `max_inflight_messages`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes`, `max_packet_size`, `retain_expiry_interval`, `retain_available`, `check_retain_source`, `global_max_clients`, [구독·Retained·전체 큐·저널 한도](#용량과-전달-제한), Sparkplug 인식과 IoT 네임스페이스를 저장합니다. 이후 기동할 때 일치하지 않으면 거부합니다. 모든 파일을 고치고 재시작해도 이전되지 않습니다. 동작하는 설정을 백업과 함께 보관하세요.

[다시 읽을 수 있는 제한 7개](#다시-읽기와-재시작)는 따로 저장합니다. 새 브로커의 파일보다 DB의 커밋값이 우선합니다. 이후 다시 읽을 때 되돌아가지 않도록 모든 파일을 최신화하세요.

## 브리지

`bridges`의 각 객체에는 고유한 `name`과 비어 있지 않은 `addresses` 및 `topics` 배열이 필요합니다. 주소 문자열은 호스트 이름, IP, 또는 포트가 0이 아닌 `host:port`를 허용합니다. 포트를 지정할 때는 IPv6 리터럴을 대괄호로 감싸세요. 포트를 생략하면 1883을 사용합니다.

```json
{
  "bridges": [
    {
      "name": "factory",
      "addresses": ["mqtt.example.net:8883"],
      "bridge_cafile": "/etc/ssl/certs/remote-ca.pem",
      "bridge_protocol_version": "mqttv50",
      "restart_timeout": [2, 20, 30],
      "topics": [
        {"pattern": "machines/#", "direction": "out", "qos": 1, "remote_prefix": "site-west/"}
      ]
    }
  ]
}
```

토픽에는 필수 필터 문자열인 `pattern`, `"out"`(기본값), `"in"`, `"both"` 중 하나인 `direction`, 0(기본값), 1, 2 중 하나인 정수 `qos`가 있습니다. `local_prefix`와 `remote_prefix`는 와일드카드가 없는 선택적 토픽 이름 문자열입니다. `pattern`이 비어 있으면 토픽 이름만 매핑하며 두 접두사가 모두 필요합니다.

| 키 | JSON 값 |
| --- | --- |
| `local_clientid`, `remote_clientid`, `local_username`, `remote_username`, `local_password`, `remote_password`, `notification_topic` | 문자열입니다. `clientid`, `username`, `password`는 각각 해당하는 `remote_` 키의 별칭입니다. 같은 설정에 두 키를 함께 사용하지 마세요. |
| `cleansession`, `local_cleansession`, `notifications`, `notifications_local_only`, `round_robin`, `try_private`, `bridge_attempt_unsubscribe`, `bridge_outgoing_retain` | 불리언입니다. |
| `idle_timeout`, `keepalive_interval`, `bridge_session_expiry_interval` | 초 단위 정수입니다. |
| `threshold`, `bridge_max_packet_size`, `bridge_receive_maximum`, `bridge_max_topic_alias`, `bridge_tcp_user_timeout` | 정수입니다. TCP 사용자 제한 시간은 밀리초 단위입니다. |
| `restart_timeout`, `bridge_tcp_keepalive` | 재시작 지연에는 고정 정수 값이나 `[base, cap, stable]`을 사용합니다(cap과 stable은 선택 사항이며 시간은 모두 초 단위). TCP Keep Alive는 양의 정수로 구성된 `[idle, interval, counter]`이며 시간 값은 초 단위입니다. |
| `start_type`, `bridge_reload_type`, `bridge_protocol_version` | 문자열입니다. 각각 `"automatic"`, `"lazy"`, `"once"` 중 하나, `"immediate"` 또는 `"lazy"`, `"mqttv31"`, `"mqttv311"`, `"mqttv50"` 중 하나를 사용합니다. |
| `bridge_bind_address`, `bridge_cafile`, `bridge_capath`, `bridge_certfile`, `bridge_keyfile`, `bridge_alpn`, `bridge_ciphers`, `bridge_ciphers_tls1.3`, `bridge_tls_version`, `bridge_identity`, `bridge_psk` | 문자열입니다. `bridge_psk`는 `bridge_identity`와 함께 사용하는 16진수 키입니다. |
| `bridge_tls_use_os_certs`, `bridge_require_ocsp`, `bridge_insecure` | 불리언입니다. `bridge_insecure`는 호스트 이름 검증만 끄며 인증서 체인 검증은 끄지 않습니다. |

`address`는 `addresses`의 별칭이며 배열을 받습니다. 브리지 객체 하나에는 두 키 중 하나만 사용할 수 있습니다.

## 다시 읽기와 재시작

먼저 변경한 JSON을 검사합니다. 제공한 서비스에서 `sudo systemctl reload mqextended.service`는 `SIGHUP`을 보냅니다. 거부된 설정이 있는지 서비스 로그를 확인하세요. 설정을 다시 읽어도 프로세스는 재시작하지 않습니다.

| 변경 | 적용 방법 |
| --- | --- |
| MQTT 비밀번호·ACL 파일, 리스너 인증서·키 내용 | 같은 경로의 파일을 교체합니다. [자동 감지](../reference/mosquitto-compatibility.md#의도적-차이)에 실패하면 기존 파일을 유지합니다. |
| 비밀번호·ACL 경로, 익명 접근, 로그, `sys_interval` | 각 노드에 `SIGHUP`을 보냅니다. 재인증으로 연결이 끊기거나 보안 초기화 실패 시 브로커가 중단될 수 있습니다. |
| `message_size_limit`, `persistent_client_expiration`, `retain_max_age`, `queue_qos0_messages`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `clientid_prefixes` | SQL 모드에서는 한 대의 `SIGHUP`으로 전체에 커밋합니다. 재시작만으로는 변경되지 않습니다. |
| 리스너 주소·포트·프로토콜·개수, `socket_domain`, `bind_interface`, `per_listener_settings` | 재시작합니다. |
| `max_connections`, `websockets_origin`, `proxy_protocol_v2_require_tls`, `global_max_connections`, `memory_high_watermark`, `max_keepalive`, `set_tcp_nodelay` | 해당 노드를 재시작합니다. SQL에 저장된 한도는 [공유 설정](#공유-설정)을 먼저 확인합니다. |
| 저장 모드, DB 연결, `auto_recover`, `storage_kms`, 암호화 경로, `aws_iot_config`, IoT 리스너 바인딩, 플러그인 선언, `enable_control_api` | 재시작합니다. [플러그인 변경](../security/auth-plugins.md#클러스터에서) 시 노드 간 설정을 맞춥니다. |

메시지 크기 제한은 다음 발행과 새 Will부터, 세션 만료는 이후 연결 해제부터, `clientid_prefixes`는 새 연결부터 적용합니다. 리스너의 `mount_point`, `max_qos`, `accept_protocol_versions`, ID·토픽 별칭·인증서 신원 설정도 새 연결에 적용합니다. 생략한 항목은 기본값으로 돌아갈 수 있습니다.

Unix에서 `SIGUSR1`은 단독 파일 저장만 요청하며 SQL을 백업하지 않습니다. `SIGRTMIN`은 로그 파일을 다시 엽니다.
