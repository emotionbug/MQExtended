# MQExtended 브로커 설정

브로커 설정을 작성하거나 갱신할 때 이 문서를 참고하세요. MQExtended는 `-c FILE`로 지정한 파일에서 UTF-8 JSON 객체 하나를 읽습니다. 파일 확장자는 제한하지 않습니다. `--test-config -c FILE`은 브로커를 시작하지 않고 설정을 검사합니다. `SIGHUP`은 같은 JSON 파일을 다시 읽고 다시 로드할 수 있는 설정을 갱신합니다. Mosquitto의 줄 단위 설정 구문은 지원하지 않습니다. 주석, 후행 쉼표, 중복 객체 멤버를 사용하지 말고, 설정을 생략하는 대신 `null`을 쓰지도 마세요. 키는 대소문자를 구분합니다. `"true"`나 `"1883"` 같은 문자열 대신 JSON 불리언과 정수를 사용하세요. 다만 플러그인의 `options` 안에서는 값이 문자열이어야 합니다.

로컬 개발용 리스너 예시입니다.

```json
{
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ],
  "log_dest": ["stderr"],
  "log_type": ["error", "warning", "notice", "information"]
}
```

빈 객체(`{}`)를 사용하거나 `listeners` 배열이 비어 있고 포함 파일에 리스너가 없으면 브로커는 로컬 전용 기본값을 사용합니다. 명시적으로 선언한 리스너에 `host`가 없으면 루프백이 아닌 인터페이스에 바인딩될 수 있습니다. `include_dir`를 포함한 상대 경로는 해당 JSON 파일의 위치가 아니라 브로커의 작업 디렉터리를 기준으로 해석합니다. 문자열의 공백은 특별히 처리할 필요가 없습니다. 예: `"acl_file": "/etc/mqextended/site west.acl"`.

SIGHUP으로는 리스너가 바인딩하는 주소를 바꿀 수 없습니다. 명시적으로 선언한 리스너와 로컬 전용 기본값 사이를 전환하거나 `socket_domain` 또는 `bind_interface`를 변경하려면 재시작하세요.

## 루트 설정

`listeners`, `plugins`, `bridges`에는 선언을 배열로 넣으세요. Raft 설정에는 `cluster` 객체를 사용하세요. AWS IoT 엔드포인트를 사용할 경우 그 설정은 `aws_iot_config` 경로 문자열로 지정하는 별도 파일에 둡니다.

| 키 | JSON 값과 의미 |
| --- | --- |
| `user`, `pid_file` | 사용자 이름 또는 파일 경로 문자열입니다. |
| `per_listener_settings` | 불리언이며 기본값은 `false`입니다. 내장 자격 증명과 길이가 0인 클라이언트 ID에 대한 정책을 루트에서 설정할지 리스너별로 설정할지 지정합니다. |
| `allow_anonymous`, `allow_zero_length_clientid`, `auto_id_prefix`, `password_file`, `acl_file` | `per_listener_settings`가 꺼져 있을 때 전역 정책을 설정합니다. 처음 두 키는 불리언이며 나머지는 문자열입니다. 아래의 리스너 보안 설명을 참고하세요. |
| `global_max_clients`, `global_max_connections`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes` | 정수 제한값입니다. 0 또는 음수는 무제한을 뜻합니다. |
| `max_inflight_messages`, `max_keepalive` | 정수입니다. `max_inflight_messages`는 최대 65535까지 허용하며 65535 또는 0 이하는 무제한을 뜻합니다. `max_keepalive`는 0–65535초입니다. |
| `max_packet_size`, `message_size_limit` | 정수 바이트 수입니다. `max_packet_size`는 최소 20, `message_size_limit`는 0–268435455입니다. 가급적 `max_packet_size`를 사용하세요. |
| `persistent_client_expiration`, `retain_max_age` | `"30d"`와 같은 기간 문자열입니다. 단위 접미사는 `s`, `h`, `d`, `w`, `m`(30일) 또는 `y`(365일)입니다. `"never"`는 보존 기간 제한을 해제합니다. `retain_max_age`는 `0`이나 `"0"`도 허용합니다. 기본값은 각각 `"30d"`, `"90d"`입니다. |
| `retain_expiry_interval` | 스캔 간격을 분 단위 정수로 지정합니다. 최솟값은 1, 기본값은 60, 상한은 10,000,000입니다. |
| `sys_interval` | `$SYS` 갱신 간격을 초 단위 정수로 지정합니다. 범위는 0–65535입니다. |
| `queue_qos0_messages`, `retain_available`, `upgrade_outgoing_qos`, `allow_duplicate_messages`, `check_retain_source`, `set_tcp_nodelay`, `enable_control_api` | 불리언입니다. `allow_duplicate_messages`는 이미 사용이 권장되지 않습니다. |
| `clientid_prefixes` | 문자열입니다. 이미 사용이 권장되지 않습니다. |
| `packet_buffer_size`, `websockets_headers_size` | 같은 설정의 별칭이며 0–65535 범위의 정수 바이트 수입니다. 두 키를 함께 설정하지 마세요. |
| `persistence`, `retained_persistence` | 같은 설정의 별칭입니다. 불리언이며 기본값은 `false`입니다. 두 키를 함께 설정하지 마세요. 클러스터 모드는 영속 상태를 대신 Raft에 저장합니다. |
| `persistence_file`, `persistence_location` | 파일 이름(기본값 `mosquitto.db`)과 디렉터리 경로를 나타내는 문자열입니다. |
| `storage_kms` | [AWS KMS 스토리지 암호화](storage-encryption.md)를 위한 선택적 객체입니다. |
| `autosave_interval`, `autosave_on_changes` | 초 단위 정수 간격(기본값 1800)과, 시간 대신 변경 횟수를 셀지 정하는 불리언(기본값 `false`)입니다. |
| `auto_recover`, `auto_recover_timeout` | 불리언과 밀리초 단위 양의 정수 제한 시간입니다. 제한 시간을 설정하려면 복구를 활성화해야 합니다. 단독 모드에서는 기본적으로 복구를 활성화합니다. 클러스터 모드에서는 자체 `cluster.peers`에 포함된 노드에서 기본적으로 활성화합니다. |
| `log_dest` | `"stderr"`, `"stdout"`, `"syslog"`, `"topic"`, `"dlt"`, `"none"` 또는 `{"file":"/path/to/broker.log"}`를 담는 배열입니다. 파일은 최대 하나만 설정할 수 있습니다. 기본값은 `stderr`와 `dlt`입니다. |
| `log_type` | `"error"`, `"warning"`, `"notice"`, `"information"`, `"debug"`, `"subscribe"`, `"unsubscribe"`, `"internal"`, `"websockets"`, `"all"`, `"none"` 중에서 선택한 값을 담는 배열입니다. 기본값은 처음 네 값입니다. |
| `log_facility`, `log_file_max_size` | 정수입니다. `log_facility`는 syslog `local0`–`local7`에 해당하는 0–7입니다(생략하면 `daemon`을 사용합니다). `log_file_max_size`는 로그 파일을 순환시키는 바이트 단위 기준값입니다(기본값 64 MiB). 0이면 브로커가 로그 파일을 순환시키지 않습니다. |
| `connection_messages`, `log_timestamp`, `log_timestamp_format` | 처음 두 키는 불리언입니다. 마지막 키는 선택적 형식 문자열입니다. |
| `include_dir` | 디렉터리 경로 문자열입니다. 주 설정 객체에서만 한 번 지정할 수 있습니다. |

로그 배열에서 `"none"`은 앞서 누적된 항목을 모두 지웁니다. `log_type`의 `"all"`은 모든 범주를 활성화합니다. 처음 선언한 배열이 비어 있으면 해당 기본값을 빈 집합으로 바꿉니다. `memory_limit: 0`은 허용하지만 프로세스 전체의 할당량을 제한하는 양수 값은 지원하지 않습니다. `retry_interval`(정수), `dhparamfile`(경로 문자열, 리스너에도 지정 가능), `websockets_log_level`(정수)은 아무 효과가 없습니다.

주 설정 파일을 먼저 적용한 다음 `include_dir`의 `.json` 파일을 적용합니다. 파일 이름은 각 바이트를 대소문자 구분 없이 비교하고, 같으면 해당 바이트의 대소문자를 구분해 정렬합니다. 다른 확장자는 무시하며 포함 파일에서 다시 다른 파일을 포함할 수 없습니다. 주 설정 파일과 모든 포함 파일은 일반 파일이어야 하며, 전체 크기는 최대 64 MiB입니다. 리스너, 플러그인, 브리지 배열의 항목은 파일을 처리하는 순서대로 추가합니다. 루트의 스칼라 값은 대부분 나중 파일에서 덮어쓸 수 있지만 `aws_iot_config`, `storage_kms`, `auto_recover`, `auto_recover_timeout`, 루트의 `auto_id_prefix`, `log_timestamp_format`, `pid_file`, `persistence_file`, `persistence_location`은 각각 한 번만 설정할 수 있습니다. 어느 파일에서든 `per_listener_settings`를 `true`로 설정하면 전체 설정에서 활성화됩니다. 처음 나온 로그 선언은 기본값을 대체하고, 이후 선언은 파일 순서대로 누적됩니다. 클러스터 필드는 여러 파일에 나눠 둘 수 있지만 `peers` 외의 각 필드는 한 번만 설정할 수 있으며 각 피어 ID와 주소는 중복될 수 없습니다.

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

## 클러스터

`cluster_` 접두사는 `cluster` 안의 필드 이름에 붙이지 않습니다.

```json
{
  "listeners": [{"port": 1883, "host": "127.0.0.1"}],
  "cluster": {
    "node_id": 1,
    "bind": "127.0.0.1:1884",
    "peers": {"1": "127.0.0.1:1884"},
    "data_dir": "/var/lib/mqextended/raft",
    "election_timeout": [600, 1200],
    "insecure_plaintext": true
  }
}
```

이 예의 평문 연결은 공유 네트워크가 아닌 격리된 로컬 환경을 위한 것입니다. 노드 사이에 상호 TLS(mTLS)를 사용하려면 `cafile`, `certfile`, `keyfile`을 함께 지정하세요(경로 문자열). `insecure_plaintext`(불리언)는 해당 TLS 경로들과 함께 사용할 수 없으며 와일드카드 바인딩 주소를 허용하지 않습니다.

- `node_id`는 양의 정수이며 `bind`는 `IP:port` 문자열입니다(IPv6 리터럴은 대괄호로 감싸세요). `data_dir`는 경로 문자열입니다. `peers`의 각 항목은 양의 노드 ID를 나타내는 10진수 문자열을 라우팅 가능한 `IP:port` 문자열에 매핑합니다.
- `heartbeat_interval`, `lease_interval`, `lease_timeout`, `request_timeout`은 밀리초 단위 양의 정수입니다. `election_timeout`은 밀리초 단위 양의 정수로 구성된 `[minimum, maximum]`입니다. 최솟값은 하트비트 간격보다 크고 최댓값보다 작아야 합니다. 리스 제한 시간은 리스 간격보다 길어야 합니다.
- `join`은 불리언입니다. `membership_generation`은 0 이상의 정수입니다.
- `max_snapshot_size`와 `storage_reserve`는 정수 바이트 수입니다.
- `kubernetes_rollout`은 중복 없는 StatefulSet 이름을 voter(투표 멤버) ID 오름차순으로 나열한 배열입니다. 이 노드를 포함해 설정된 voter마다 이름을 하나씩 넣습니다.

멤버십과 피어 TLS는 [클러스터](cluster.md)를, 롤아웃 방법은 [Kubernetes에 설치](../install/kubernetes.md#재시작과-업그레이드)를 참고하세요.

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
