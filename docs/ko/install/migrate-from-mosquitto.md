# Mosquitto에서 이전하기

클라이언트 주소, 프로토콜, 자격 증명과 토픽을 유지하면서 브로커 설정을 교체합니다. 필요하다면 `mosquitto.db` 복사본을 가져옵니다. 실제 전환 전에 격리된 주소와 일회용 저장소에서 연습하세요.

## 1. 호환성 확인

기준은 Mosquitto **2.1.4**입니다. [미지원 지시어](../reference/mosquitto-compatibility.md#지원하지-않는-지시어), [플러그인](../reference/mosquitto-compatibility.md#플러그인), [기본 제한](../reference/mosquitto-compatibility.md#기본값)을 확인하세요.

- 기본 패킷 한도는 2,000,000바이트, 클라이언트별 큐는 16 MiB, 오프라인 세션 만료는 30일입니다. 세션을 더 오래 보관해도 메시지 수명 90일은 늘어나지 않습니다.
- 솔트 12·64바이트의 `$7$` 및 기존 `$6$` 해시를 지원합니다. 모든 비밀번호 플러그인과 해시를 지원하는 것은 아닙니다.
- 롤백용으로 `mosquitto.conf`, 서비스 정의, TLS 파일, 비밀번호와 ACL, Dynamic Security 정책, 원본 DB를 보관합니다.

## 2. 재접속 방식 확인

`connection_messages true`일 때 로그에서 프로토콜, 세션 초기화 여부, keepalive를 확인할 수 있습니다.

```text
New client connected from 10.1.2.3:51234 as sensor-01 (p2, c0, k60, u'dev').
```

```sh
grep 'New client connected' mosquitto.log \
  | sed -E 's/.* as (.+) \(p([0-9]), c([0-9]), k([0-9]+).*/p\2 c\3 k\4/' | sort | uniq -c | sort -rn
```

`k60`은 60초입니다. Mosquitto 2.0까지 `p1`과 `p2`는 각각 MQTT 3.1과 3.1.1입니다. 2.1과 MQExtended는 `p3`과 `p4`를 씁니다. `p5`는 MQTT 5입니다.

MQTT 3.x에서 `c0`은 영속 세션입니다. MQTT 5는 Clean Start와 Session Expiry를 함께 확인하세요. 재구독하지 않는 클라이언트를 찾고 장애 로그나 연결 차단 테스트로 자동 재접속을 확인합니다. 재시도하지 않는 클라이언트는 전환 시 다시 시작해야 합니다.

## 3. 설정 변환

`mosquitto.conf`를 직접 읽지 않습니다. 리스너, 보안 범위, 플러그인, 브리지, 추가 파일을 [JSON으로 변환](../operate/configuration.md)합니다. `include_dir`은 `.json`만 읽습니다. 비밀번호, ACL, [Dynamic Security](../security/dynamic-security.md) 형식은 그대로입니다.

다음은 기존 TLS와 인증 파일을 쓰는 테스트용 설정입니다. 저장소는 5단계에서 추가합니다.

```json
{
  "standalone": true,
  "password_file": "/etc/mosquitto/passwd",
  "acl_file": "/etc/mosquitto/acl",
  "listeners": [
    {
      "port": 8883,
      "certfile": "/etc/mosquitto/tls/server.pem",
      "keyfile": "/etc/mosquitto/tls/server.key",
      "listener_allow_anonymous": false
    }
  ]
}
```

바인드 주소를 유지하세요. 리스너별 인증은 `per_listener_settings: true`를 설정하고 각 리스너에 파일 경로를 지정합니다. 가져온 기록은 포트가 일치하는 첫 번째 클라이언트 리스너에 연결되므로 포트와 순서를 유지합니다.

## 4. 전환 연습

`mqextended --test-config -c /etc/mqextended/mqextended.json`은 비밀번호·ACL 파일, 소켓 바인딩, DB 쓰기까지 확인하지 않습니다. 실제 서비스 계정으로 격리된 브로커를 시작해 허용·거부 동작, TLS, Retained 메시지, 영속 세션 재접속을 확인하세요. [Linux 유닛](linux.md#linux-서비스-설치)을 사용하거나 다음과 같이 실행합니다.

```ini
ExecStart=/opt/mqextended/current/bin/mqextended -c /etc/mqextended/mqextended.json
```

제공한 유닛에는 `-d`를 쓰지 마세요. [서비스 동작](linux.md#서비스-동작)과 [설정 반영 방법](../operate/configuration.md#다시-읽기와-재시작)을 확인하세요. 운영 DB는 테스트 세션이 없는 빈 DB로 따로 준비합니다.

## 5. 데이터 이전

트래픽을 차단하고 Mosquitto를 정상 종료한 뒤 마지막 `mosquitto.db`를 복사합니다. 원본은 그대로 보관하세요. Retained 메시지, 영속 세션, 구독, 대기·전송 중 메시지를 가져옵니다. Mosquitto는 발행 시각을 저장하지 않아 가져온 시점부터 90일을 계산합니다. MQTT 만료가 더 빠르면 그 시점을 따릅니다.

### SQL로 이전

예제에서 `standalone`과 `persistence`를 제거하고 다음 설정을 병합하세요. [DB 연결 정보](../operate/cluster.md)와 경로는 환경에 맞게 변경합니다.

```json
{
  "shared_database": {
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf",
    "import_mosquitto": true
  },
  "persistence_location": "/var/lib/mqextended",
  "persistence_file": "mosquitto.db"
}
```

빈 저장소에 **브로커 한 대만** 시작합니다. DBA가 관리하면 `shared_database`에 `schema_mode: manual`을 추가하세요. 파일 경로는 가져올 원본이지 두 번째 저장소가 아닙니다. Helm은 이 파일을 마운트하지 않으므로 StatefulSet을 시작하기 전에 파일에 접근 가능한 브로커에 같은 [공유 설정](../operate/configuration.md#공유-설정)을 지정해 가져옵니다.

### 단독 모드로 이전

`"standalone": true`를 유지하고 `"persistence": true`, `persistence_location`, `persistence_file`을 추가해 복사본을 가리킵니다. 기존 `.mqx`가 없는 쓰기 가능한 디렉터리를 사용하세요. 사용자 정의 유닛의 `MOSQUITTO_PERSISTENCE_LOCATION`은 JSON보다 우선합니다. 제공한 유닛은 이 변수를 해제합니다. [암호화한 로컬 저장소](../operate/storage-encryption.md)로 직접 가져오기는 지원하지 않습니다.

### 가져온 결과 확인

로그에서 `Imported Mosquitto persistence database from …`과 복원 건수를 확인합니다. 원본 파일이 없거나 기존 저장소가 있으면 가져오지 않고도 시작할 수 있습니다. 알고 있는 Retained 값과 세션 재개를 확인하세요. 이후 SQL 설정에서 `import_mosquitto`를 끄고, 임시 브로커를 종료한 뒤에만 ID를 재사용합니다.

원본 DB가 없다면 영속 세션은 빈 상태에서 시작합니다. Retained 값을 보존하려면 발행을 멈추고 기존 브로커를 종료하기 **전에** 읽기 권한으로 필요한 토픽을 구독해 저장하세요. `#`은 `$`로 시작하는 토픽과 일치하지 않습니다. 새 브로커로 클라이언트를 받기 전에 retain 플래그로 다시 발행합니다.

## 6. 전환

두 브로커는 상태를 교환하지 않으므로 같은 주소에서 Mosquitto와 MQExtended를 동시에 서비스하지 마세요.

1. [준비 상태](../operate/monitoring.md)와 이전 결과를 확인한 뒤 증설합니다. 여러 대라면 서로 다른 브로커로 발행과 구독을 시험합니다.
2. 서비스 주소를 전환하고 재접속, 인증 오류, 대기 메시지 전달을 확인합니다.
3. 롤백할 때는 MQExtended를 중지하고 기존 설정과 DB로 Mosquitto를 시작합니다. 전환 이후 변경분은 반영되지 않습니다.
