# Mosquitto에서 마이그레이션

클라이언트를 변경하지 않고 운영 중인 Mosquitto 배포를 MQExtended로 옮기는 절차입니다. MQExtended와 Mosquitto 2.1.4의 동작 차이는 [Mosquitto 호환성](../reference/mosquitto-compatibility.md)에서 확인하세요.

## 1. 설정 확인

기존 `mosquitto.conf`를 [MQExtended 브로커 설정](../operate/configuration.md)에 따라 새 JSON 파일로 변환하세요. 두 브로커는 서로 다른 형식의 설정을 받습니다. MQExtended는 `mosquitto.conf`를 읽지 않으며, 파일 이름만 바꿔도 형식이 변환되지는 않습니다. 롤백할 수 있도록 원본 파일을 보관하세요. 각 리스너, TLS와 인증의 적용 범위, 플러그인, 브리지, 포함된 파일을 확인하세요. `include_dir`를 사용한다면 포함된 파일도 변환하세요. MQExtended는 디렉터리의 `.json` 파일만 정렬 순서대로 읽습니다. 마이그레이션이 가능한지 판단하기 전에 [지원하지 않는 지시어](../reference/mosquitto-compatibility.md#지원하지-않는-지시어)를 확인하세요.

예를 들어 Mosquitto가 포트 8883에서 TLS로 MQTT를 제공하고 전역 비밀번호와 ACL 설정을 사용한다면, MQExtended 설정 파일은 다음과 같이 작성할 수 있습니다.

```json
{
  "password_file": "/etc/mosquitto/passwd",
  "acl_file": "/etc/mosquitto/acl",
  "listeners": [
    {
      "port": 8883,
      "protocol": "mqtt",
      "certfile": "/etc/mosquitto/tls/server.pem",
      "keyfile": "/etc/mosquitto/tls/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

필요에 따라 기존 바인드 주소, 포트, 자격 증명 경로를 사용하세요. 리스너마다 다른 자격 증명을 사용하려면 `per_listener_settings`를 `true`로 설정하고, 각 경로를 해당 리스너 객체에 지정하세요. 플러그인은 [인증 플러그인](../security/auth-plugins.md)과 [Dynamic Security](../security/dynamic-security.md)를 참고하세요.

브로커를 시작하지 않고 새 파일을 검사하세요.

```sh
mqextended --test-config -c /etc/mqextended/mqextended.json
```

알 수 없거나 유효하지 않은 JSON 설정은 무시되지 않고 설정 오류가 됩니다. 이 검사는 `password_file`이나 `acl_file`을 열거나 소켓을 바인딩하지 않습니다. 파일 접근, TLS, 인증을 확인하려면 테스트 환경에서 브로커를 시작하세요. 비밀번호 파일과 ACL 파일, 플러그인의 별도 Dynamic Security 정책 JSON은 원래 형식을 유지합니다.

파일에서 생략한 설정에는 MQExtended의 [기본값](../reference/mosquitto-compatibility.md#기본값)이 적용됩니다. 디바이스가 몇 달씩 접속하지 않는다면 오프라인 세션 만료 기간 30일과 클라이언트당 큐 상한 16 MiB를 확인하세요. 세션을 더 오래 유지하면 구독은 보존되지만, 수명인 90일이 지난 메시지는 보존되지 않습니다.

## 2. 사용 중인 Mosquitto 버전 확인

MQExtended는 Mosquitto 2.1.4의 동작을 재현합니다. 이전 Mosquitto 버전을 사용한다면 클라이언트가 의존하는 기본값 중 달라진 것이 있는지 비교하세요. 가장 자주 문제가 되는 항목은 다음과 같습니다.

- 2.1.4의 `max_packet_size` 기본값은 2 000 000바이트입니다. 더 큰 패킷을 보내는 클라이언트가 있다면 이 값을 명시적으로 설정하세요.
- 모든 2.x 버전의 `password_file` 해시(`$7$`, 12바이트 또는 64바이트 솔트)를 불러올 수 있습니다. 1.x의 `$6$` 해시도 불러올 수 있습니다.
- 연결 로그의 프로토콜 표기가 달라집니다. 2.0까지는 `p1`이 MQTT 3.1, `p2`가 3.1.1입니다. 2.1부터는(MQExtended도 동일) `p3`이 3.1, `p4`가 3.1.1입니다. `p5`는 모든 버전에서 MQTT 5입니다. 로그 파서를 조정하세요.

## 3. 브로커에서 클라이언트 동작 파악

클라이언트를 직접 확인할 수는 없지만 Mosquitto 로그에서는 클라이언트의 설정을 확인할 수 있습니다. `connection_messages true`로 설정하면 다음과 같이 기록됩니다.

```text
New client connected from 10.1.2.3:51234 as sensor-01 (p2, c0, k60, u'dev').
```

`c0`은 영속 세션(clean session 비활성화), `k`는 Keep Alive, `u`는 사용자 이름을 뜻합니다. 다음 명령으로 집계하세요.

```sh
grep "New client connected" mosquitto.log \
  | sed -E 's/.* as (.+) \(p([0-9]), c([0-9]), k([0-9]+).*/p\2 c\3 k\4/' | sort | uniq -c | sort -rn
```

그런 다음 트래픽이 적을 때 Mosquitto를 한 번 재시작하고 두 가지를 확인하세요.

- 모든 클라이언트가 다시 연결합니까? 자동 재연결 기능이 없는 클라이언트는 전환할 때 재시작해야 합니다.
- `c0` 클라이언트가 다시 연결한 후 SUBSCRIBE를 다시 보냅니까? 그렇지 않으면 브로커가 세션을 유지하는 데 의존하므로 5단계에 따라 세션을 이전하세요.

## 4. `mosquitto` 대신 MQExtended 실행

`mqextended`는 명령줄 플래그(`-c`, `-d`, `-p`, `-v`, `--test-config`)를 그대로 지원합니다. 서비스 유닛이나 컨테이너 진입점을 변경해 `mqextended` 실행 파일을 사용하고 **검증한 JSON 파일의 경로도** 전달하세요. 예를 들어 [단독 Linux 서비스 설치](linux.md#단독-linux-서비스-설치)에서 제공하는 systemd 유닛은 다음과 같이 실행합니다.

```ini
ExecStart=/opt/mqextended/current/bin/mqextended -c /etc/mqextended/mqextended.json
```

systemd 유닛을 변경했다면 서비스를 시작하기 전에 `systemctl daemon-reload`를 실행하세요. 프로세스 관리자 설정을 확인하세요.

- `Type=notify` 유닛에서 브로커는 리스너가 열리면 `READY=1`을 보냅니다. 워치독 제한 시간이 2초 이상이면 브로커는 제한 시간의 4분의 1마다 [로컬 브로커의 활성 상태](../operate/monitoring.md#http-api)를 검사합니다. 검사 주기는 초 단위로 내림하되 최소 1초입니다. 브로커 런타임과 해당하는 경우 로컬 Raft 코어가 응답할 때만 `WATCHDOG=1`을 보냅니다. 배포용 유닛은 `WatchdogSec=5min`(검사 주기 75초)과 `TimeoutStartSec=30min`을 설정합니다.
- [브로커 프로세스 어디에서든 발생한 패닉](../operate/cluster.md#자동-복구)은 프로세스를 종료시킵니다. 장애 시 브로커를 재시작하는 프로세스 관리자를 사용하세요. 배포용 systemd 유닛에는 `Restart=on-failure`가 설정되어 있습니다. 커밋된 클러스터 상태와 마지막으로 완료된 단독 브로커 스냅샷은 정상 종료하지 않아도 복구할 수 있습니다.
- Unix에서 브로커는 시작할 때 소프트 `RLIMIT_NOFILE`을 상속받은 하드 한도까지 높입니다. 배포용 유닛은 `LimitNOFILE=1048576`을 설정합니다. 파일 디스크립터 수에 유한한 한도가 있으면 스토리지, 피어, 로그에 필요한 몫을 예약하고, HTTP API 연결에 사용할 몫은 따로 할당합니다. 파일 디스크립터 예산이 소진되면 새 연결은 예약된 디스크립터를 사용하지 않고 리스너의 대기열에서 기다립니다. 리스너는 연결 수락 오류가 이어지는 동안 `Listener accept failed: …`를 한 번만 기록하고, 재시도 간격을 100밀리초에서 5초까지 늘립니다.
- 브로커를 root로 시작하면 Mosquitto와 같이 `PUID`/`PGID`를 따르며, 설정을 읽은 직후 인증서, 자격 증명 파일이나 리스너를 열기 전에 `user`(기본값 `mosquitto`)의 권한으로 낮춥니다. 이후 1024 미만의 포트를 사용하려면 Mosquitto와 같은 capability 설정이 필요합니다.
- 브로커를 root로 실행하는 대신 배포용 systemd 유닛을 사용하면 샌드박스가 관리하는 상태 디렉터리 외부 경로는 읽기 전용이 되며 홈 디렉터리에는 접근할 수 없습니다. 서비스에는 TLS 키와 자격 증명에 접근할 권한을 주되, 모든 사용자가 읽을 수 있게 하지는 마세요.
- `-d`는 브로커를 데몬으로 실행합니다. `pid_file`은 Mosquitto와 같은 방식으로 작성하고 삭제하며, `UMASK_SET`이 적용됩니다.
- `--version`은 리스너를 열지 않고 MQExtended 릴리스를 출력합니다. 실행 파일의 버전을 확인할 때는 `$SYS`의 Mosquitto 호환 버전 대신 이 옵션을 사용하세요.
- MQTT 및 HTTPS 리스너의 TLS 파일을 기존 경로에서 교체하세요. 그러면 브로커가 파일을 [자동으로 다시 불러옵니다](../reference/mosquitto-compatibility.md#의도적-차이). SIGHUP도 여전히 즉시 다시 불러오기를 시도합니다. 설정에서 새 `certfile`, `keyfile`, `crlfile` 경로를 읽으며, 생략한 항목은 기존 경로를 유지합니다.
- 설정된 `password_file`과 `acl_file`을 기존 경로에서 교체하세요. 그러면 브로커가 [정책을 자동으로 다시 불러옵니다](../reference/mosquitto-compatibility.md#의도적-차이). 자동 다시 불러오기와 SIGHUP 모두 기존 MQTT 클라이언트를 재인증하고 HTTP 접근 권한을 갱신합니다. 경로나 다시 불러올 수 있는 다른 설정을 변경하려면 JSON 및 참조 파일을 모두 작성한 다음 SIGHUP을 보내세요. SIGHUP은 바인딩된 리스너의 익명 접근 설정도 다시 읽습니다. Mosquitto의 `listener__set_defaults`와 마찬가지로 각 리스너의 옵션을 기본값으로 되돌린 다음 다시 읽고, 새 연결에 적용합니다. 해당 옵션은 `mount_point`, `max_qos`, `accept_protocol_versions`, `use_username_as_clientid`, 클라이언트 ID와 토픽 별칭 한도, `require_certificate`, `use_identity_as_username`, `use_subject_as_username`입니다. 리스너를 추가하거나 제거할 때, 또는 `per_listener_settings`, `max_connections`, `websockets_origin`, `proxy_protocol_v2_require_tls`를 변경할 때는 재시작해야 합니다. SIGUSR1은 영속화 파일을 저장하고 SIGRTMIN은 로그 파일을 다시 엽니다.
- SIGHUP은 Mosquitto 2.1.4에서 적용되는 브로커 전역 옵션(`conf.c: config__copy`)을 같은 시점에 적용합니다. `message_size_limit`는 다음 PUBLISH에(Will 메시지는 다음 CONNECT에), `persistent_client_expiration`은 이후 연결이 끊긴 세션에, `queue_qos0_messages`, `upgrade_outgoing_qos`, `allow_duplicate_messages`는 다음에 큐에 넣거나 전달하는 메시지에, `clientid_prefixes`는 다음 CONNECT에 적용됩니다. MQExtended는 retained 메시지를 일괄 정리할 때 사용할 `retain_max_age`도 다시 불러옵니다. 다음 제한은 시작 시의 값을 유지합니다. `global_max_clients`, `global_max_connections`, `max_inflight_messages`, `max_inflight_bytes`, `max_queued_messages`, `max_queued_bytes`, `max_keepalive`, `max_packet_size`, `check_retain_source`, `retain_expiry_interval`, `retain_available`, `set_tcp_nodelay`. SIGHUP으로 이 중 하나를 변경하려고 하면 재시작이 필요하다는 메시지가 로그에 남습니다.
- MQTT 리스너 중 하나라도 시작할 수 없으면(포트 사용 중, 인증서를 불러올 수 없음, 호스트 이름을 확인할 수 없음) 브로커는 상태 코드 1로 종료합니다. `http_api` 리스너가 실패해도 브로커가 중지되지는 않지만, `http_api` 리스너만 있는 설정으로는 브로커가 시작되지 않습니다.

## 5. 상태 이전

`"persistence": true`로 설정하면 MQExtended는 처음 시작할 때 Mosquitto의 `mosquitto.db`를 읽어 retained 메시지, 구독을 포함한 영속 세션, 큐에 쌓인 메시지와 전송 중(in-flight)인 메시지를 가져옵니다. 원본 파일에는 쓰지 않습니다. 자체 상태는 원래 경로에 `.mqx`를 덧붙인 파일에 저장하며, 그 이후에는 이 파일을 우선합니다.

Mosquitto는 발행 시각을 저장하지 않습니다. MQExtended는 메시지를 가져온 시점부터 각 메시지의 수명 90일을 계산합니다. 기존 MQTT 만료 시점이 더 이르면 그 시점을 우선합니다. 자체 스냅샷에 만료 시점을 기록하므로 재시작해도 90일이 다시 주어지지 않습니다.

- **단독 브로커:** Mosquitto를 중지해 데이터베이스를 저장하게 하세요. 저장한 데이터베이스를 복사해 MQExtended 서비스가 쓸 수 있는 상태 디렉터리에 넣으세요. `persistence_location`과 `persistence_file`이 그 사본을 가리키도록 설정하고, 새 JSON 파일로 MQExtended를 시작하세요. 배포용 systemd 유닛을 사용한다면 위치를 `/var/lib/mqextended`로 설정하세요. 기존 사용자 지정 유닛에서 `MOSQUITTO_PERSISTENCE_LOCATION`을 설정할 수도 있으며, 이 경우 JSON에 지정된 위치보다 우선합니다.
- **클러스터:** ID가 가장 낮은 노드의 첫 시작에만 `persistence`를 활성화하고, `persistence_location`과 `persistence_file`이 해당 노드의 Mosquitto 데이터베이스를 가리키도록 설정하세요. 그 노드는 클라이언트 연결을 받기 전에 복제 로그를 통해 가져오기를 수행하므로 모든 노드가 같은 상태를 받습니다. 마지막 부분을 적용할 때까지 가져온 레코드는 하나도 보이지 않습니다. 한 시간 동안 진행되지 않으면 클러스터는 완료되지 않은 가져오기를 포기하고 다시 클라이언트 연결을 받습니다. 다른 노드에서는 물론, 부트스트랩 이후에는 `persistence` 설정이 동작을 바꾸지 않습니다. 클러스터 상태는 항상 영속화합니다. [클러스터에서](../security/dynamic-security.md#클러스터에서) Dynamic Security(동적 보안)를 사용한다면 같은 노드가 `dynamic-security.json`을 가져옵니다.

단독 브로커에서 자동 저장이 실패하면 새 트래픽을 기다리지 않고 재시도합니다. 대기 시간은 1초부터 시작해 최대 60초까지 두 배씩 늘어납니다. 아직 저장하지 않은 변경 사항은 대기 상태로 남습니다. 설정을 다시 불러오면 대기 시간이 초기화됩니다. 수동 저장과 종료 시 저장은 대기하지 않으며, 마지막 저장이 실패하면 브로커는 0이 아닌 상태 코드로 종료합니다. 영속화 위치를 변경할 때 기존 스냅샷을 불러오려면 재시작하세요. 설정을 다시 불러와도 브로커가 한 번도 불러오지 않은 파일에는 덮어쓰지 않습니다. `auto_recover`가 활성화되어 있으면 손상되었지만 형식을 식별할 수 있는 자체 평문 이미지를 별도 경로로 옮길 수 있습니다. 형식을 알 수 없거나 암호화된 저장소를 인증하지 못하면 데이터를 폐기하지 않고 시작을 중단합니다. `auto_recover`가 비활성화되어 있으면 손상된 평문 이미지의 형식을 식별할 수 있어도 시작을 중단합니다.

단독 브로커의 콜드 백업을 만들려면 브로커를 정상적으로 중지한 다음 자체 `.mqx` 파일, 설정, 그리고 설정에서 참조하는 자격 증명을 함께 백업하세요. 클라이언트를 다시 연결하기 전에 같은 릴리스의 격리된 브로커에 원래 권한을 유지해 복원하세요. `.mqx` 파일을 빼면 이전 `mosquitto.db`를 다시 가져올 수 있습니다. 한 가지 예외가 있습니다. 자동 복구 후에는 브로커가 새 상태를 처음 저장하기 전에 비정상 종료했더라도 `.mqx.discarded` 파일이 있으면 다시 가져오지 않습니다. 복제된 상태에는 [콜드 백업과 복원](../operate/backup-and-restore.md#콜드-백업과-복원)의 클러스터 복원 절차를 따르세요.

KMS로 보호하는 스토리지에서는 각 노드의 래핑된 데이터 키가 담긴 봉투(envelope) 파일도 백업하세요. 파일을 같은 절대 경로에 복원하고 원래 KMS 키로 복호화할 권한을 유지하세요. 이 모드에서는 의도적으로 평문 Mosquitto 마이그레이션과 자동 Raft 재시드를 지원하지 않습니다. [AWS KMS 스토리지 암호화](../operate/storage-encryption.md)를 참고하세요.

영속화 파일이 없다면 전환 직전에 retained 메시지를 대신 복사하세요. 모든 토픽을 읽을 수 있는 사용자로 Mosquitto의 `#`을 구독하고 retain 플래그와 함께 전달된 메시지를 모두 수집한 다음, 각 메시지를 retain 플래그와 함께 MQExtended로 발행하세요. 전환 후에 복사하면 클라이언트가 이미 갱신한 값을 덮어씁니다. 이 경우 영속 세션은 빈 상태로 시작합니다.

## 6. 전환

Mosquitto와 MQExtended가 같은 주소 뒤에서 클라이언트에 동시에 서비스를 제공하면 안 됩니다. 두 브로커 사이에 메시지가 전달되지 않습니다.

1. 실제 클라이언트의 연결 대상을 바꿔 MQExtended 노드를 테스트하세요. 테스트 머신 한 대에서 `/etc/hosts` 또는 DNAT 규칙을 사용하세요.
2. Mosquitto를 중지하고 상태를 이전한 뒤(5단계), 로드 밸런서의 백엔드를 MQExtended 노드로 바꾸세요.
3. 새 배포를 신뢰할 수 있을 때까지 Mosquitto를 삭제하지 말고 원래 `mosquitto.conf`와 서비스 설정을 보관하세요. 롤백하려면 MQExtended를 중지하고 원래 설정과 변경하지 않은 `mosquitto.db`로 Mosquitto를 시작하세요. 전환 이후 MQExtended에서 일어난 변경은 Mosquitto로 돌아가지 않습니다.
