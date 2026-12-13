# 테스트

사용자에게 보이는 변경을 검증하는 가장 작은 범위부터 실행하세요. [빌드 도구](development.md#빌드-도구)를 먼저 준비합니다. DB 테스트는 PostgreSQL 도구가 필요하고 Mosquitto와 비교할 때만 별도 기준 빌드가 필요합니다.

## 명령

저장소 루트에서 `mqx-broker`를 변경한 크레이트 이름으로 바꿔 실행합니다.

```sh
cargo test --locked -p mqx-broker
cargo clippy --locked -p mqx-broker --all-targets -- -D warnings
cargo fmt --all --check
```

주요 변경을 마쳤을 때는 `cargo test --locked --workspace`와 `cargo clippy --locked --workspace --all-targets -- -D warnings`도 실행합니다. 기본 제외된 테스트에는 아래 준비가 더 필요합니다.

| 변경 | 추가 확인 |
| --- | --- |
| SQL, 장애 전환, 임대, 브로커 시작 | [공유 DB 테스트](#공유-db-테스트) |
| MQTT 호환성 | [차등 테스트](#차등-테스트), [클라이언트 SDK](#클라이언트-sdk-상호-운용성) |
| IoT 또는 저장소 암호화 | [로컬 AWS 환경](#aws-iot와-저장소-암호화) |
| Linux 권한·데몬 | 격리된 VM에서 [root 프로세스 확인](#root-프로세스-확인) |
| Helm 값이나 롤아웃 | 일회용 kind 클러스터에서 [워크플로](../../../.github/workflows/kubernetes.yml)와 [차트 시나리오](../../../scripts/test-kubernetes.sh) |
| 처리량 또는 지연 | 릴리즈 빌드 [성능 측정](../operate/performance.md) |

## 공유 DB 테스트

일반 계정으로 실행하세요. 기본 테스트는 전용 Unix 소켓으로 임시 PostgreSQL 인스턴스를 실행합니다. `pg_config --bindir`에 서버 바이너리를 설치하거나 `MOSQUITTO_AUTH_PLUG_POSTGRES`에 해당 경로를 지정합니다.

```sh
cargo build --locked -p mqx-server
python3 scripts/test-shared-database.py
```

`MQEXTENDED_BIN`을 지정하지 않으면 `target/debug/mqextended`를 사용합니다. 동시 쓰기 순서, ID 중복, 세션 인수, Will, 오프라인 전달, QoS 2, SQL 행과 재시작을 확인합니다. PostgreSQL은 수동 설치와 최소 권한, 동시 쓰기 롤백, 테이블 잠금 중 다른 브로커 시작, 등록 전 저널 누락 거부, DB 단절도 확인합니다.

MySQL, MariaDB, Oracle은 **새로 만든 일회용** DB나 스키마를 쓰세요. 실제 데이터를 기록합니다. `MQX_TEST_CONNECTION_FILE`에 [연결 파일](../operate/cluster.md#연결-파일)을, `MQX_TEST_ENGINE`에 `mysql`, `mariadb` 또는 `oracle`을 지정합니다.

```sh
MQX_TEST_ENGINE=mysql MQX_TEST_CONNECTION_FILE=/path/to/test-database.conf \
    python3 scripts/test-shared-database.py
```

기본값은 `MQX_TEST_SCHEMA_MODE=auto`입니다. DML 전용 계정을 검사하려면 별도의 빈 DB에 DBA가 [같은 버전의 스키마를 설치](../reference/database.md#ddl-직접-적용)하고 `MQX_TEST_SCHEMA_MODE=manual`로 실행하세요.

## 테스트 종류

| 종류 | 목적과 예 |
| --- | --- |
| 원본 사례표 | `test/unit/libcommon/topic_test.c`에서 추출한 `crates/mqx-topic/tests/mosquitto_topic_test.rs` 등으로 원본과 비교 |
| 도구 출력 | `mosquitto_passwd`의 해시를 `mqx-auth`가 읽는지 확인 |
| 단위 | ACL 검사 순서와 `strtok` 동작 등 개별 규칙과 경곗값 |
| 속성 | 생성한 입력의 인코딩 왕복, 패닉 여부, 기준 토픽 모델과의 일치 |
| 차등 | `mosquitto_pub`와 코덱, `mqx-difftest`로 비교한 실제 브로커 통신 |
| DB 장애 | DB가 멈추면 작업을 거부하고 브로커 장애 후 세션을 유지하는지 확인 |
| 프로세스·전송 | systemd watchdog 알림, 상속한 파일 디스크립터 한도와 TCP keepalive |

회귀가 발생했을 때 클라이언트가 겪을 실패를 테스트 이름으로 사용합니다. 기본값, 단순 입력 반복이나 표현 자체는 검증하지 않습니다.

## 원본 사례표

원본 테스트에서 사례를 추출하고 파일 상단에 출처를 적습니다. 기준 버전 변경 시 원본에서 다시 생성하세요. 테스트를 통과시키려고 사례를 직접 고치지 않습니다.

## 차등 테스트

별도 [Mosquitto 기준 빌드](development.md#mosquitto-기준-빌드)가 필요해 기본적으로 `#[ignore]`입니다. 필요한 실행 파일이 없다면 조용히 통과하지 않고 실패해야 합니다.

| 변수 | 경로 |
| --- | --- |
| `MOSQUITTO_BUILD_DIR` | Mosquitto 2.1.4 빌드(`src/mosquitto`, `client/mosquitto_{pub,sub}`, `apps/mosquitto_passwd/`) |
| `MOSQUITTO_WS_BUILD_DIR` | `mqx-ws`용 `WITH_WEBSOCKETS=ON` 빌드 |
| `MOSQUITTO_HTTP_BUILD_DIR` | `$SYS`와 HTTP API용 `WITH_HTTP_API=ON` 빌드 |
| `MOSQUITTO_PLUGIN_BUILD_DIR` | `mosquitto_ctrl`로 제어하는 Dynamic Security용 `WITH_PLUGINS=ON` 빌드 |
| `MQEXTENDED_BIN` | 검사할 브로커, 기본 `target/debug/mqextended` |

```sh
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build \
    cargo test --locked -p mqx-codec --test mosquitto_wire -- --ignored
```

`mqx-difftest`는 `mqx-codec` 기반 MQTT 3·5 클라이언트를 실행합니다. Mosquitto에는 줄 단위 설정을, MQExtended에는 같은 [JSON 설정](../operate/configuration.md)을 전달합니다.

| 테스트 접미사 | 비교 대상 |
| --- | --- |
| `mosquitto_self` | Mosquitto에서 두 번 실행해 기록이 같은지 확인 |
| `cross_broker` | Mosquitto와 단독 MQExtended의 패킷 ID, 플래그, 속성을 포함한 전체 기록 |
| `cross_cluster` | Mosquitto와 클라이언트를 세 대에 돌아가며 연결한 MQExtended의 기록 |

자동 생성한 클라이언트 ID와 시계에 의존하는 만료값만 형식을 검사한 뒤 정규화합니다. 클라이언트 간 순서가 중요하면 시간을 추측하지 말고 응답을 기다립니다. 새 시나리오는 Mosquitto의 `test/broker/*.py`에서 찾고 출처를 적으세요.

의도적으로 다른 동작은 패킷을 무시하지 말고 각 브로커의 응답을 따로 확인합니다. Retained 만료 시나리오는 1분간 실제 정리를 기다리고 재전송 순서, `$root/#`와 정확한 `$root` 구독을 비교합니다.

### 외부 인증

`auth_plug`, `go_auth`는 같은 실제 백엔드로 원본 플러그인과 [Rust 구현](../security/auth-plugins.md)을 비교합니다. MQTT뿐 아니라 중복을 포함한 HTTP·JWT 요청 전체와 PostgreSQL·MariaDB·Redis 작업 수를 대조합니다. 캐시를 끄면 검사당 요청 한 번이기 때문입니다. 스크립트 종료 즉시 대조하므로 마지막 검사의 결과도 실제 전달처럼 관찰 가능한 동작으로 확인하세요. `mqx-extauth`는 gRPC를 포함해 백엔드별로 비교합니다. [기준 빌드](development.md#레거시-mosquitto-auth-plug)를 준비하세요.

### 클라이언트 SDK 상호 운용성

`client_sdks`는 수정하지 않은 라이브러리로 Mosquitto 2.1.4, 단독 MQExtended와 세 대의 MQExtended에 접속합니다. 세 대를 쓸 때 발행자와 구독자를 서로 다른 브로커에 연결합니다.

| 클라이언트 | 전송 | 시나리오 |
| --- | --- | --- |
| [Eclipse Paho Python 2.2.0](https://pypi.org/project/paho-mqtt/2.2.0/) | TCP | MQTT 3.1 Retained QoS 2, 3.1.1 세션 재개 후 오프라인 전달, MQTT 5 이진 Correlation Data 요청·응답 |
| MQTT.js 5.16.1 | TCP·WebSocket | MQTT 3.1.1 QoS 2, MQTT 5 일괄 구독, No Local, Retain As Published, 여러 User Properties, 요청·응답 |

Python 3.9 이상과 Node.js 24를 `PATH`에 두고 저장소 루트에서 실행합니다.

```sh
python3 -m venv "$HOME/mqx-reference/venv"
. "$HOME/mqx-reference/venv/bin/activate"
python3 -m pip install --require-hashes --only-binary=:all: -r crates/mqx-difftest/tests/clients/requirements.txt
npm ci --prefix crates/mqx-difftest/tests/clients --ignore-scripts --no-audit --no-fund
cargo build --locked -p mqx-server
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build MOSQUITTO_WS_BUILD_DIR=$HOME/mqx-reference/mosquitto/build-ws \
  cargo test --locked -p mqx-difftest --test client_sdks -- --ignored
```

검증 범위는 위 시나리오에 한정됩니다. [프로토콜과 전송 범위](../reference/mosquitto-compatibility.md#표준과-릴리스-범위)를 참고하세요.

## AWS IoT와 저장소 암호화

`mqextended` 빌드 후 Python 가상 환경에서 [IoT 엔드포인트](../aws-iot/endpoint.md)와 [암호화](../operate/storage-encryption.md)를 확인합니다.

```sh
python3 -m pip install --require-hashes --only-binary=:all: -r scripts/test-iot-sdk-requirements.txt
python3 scripts/test-iot-sdk.py
python3 scripts/test-iot-provisioning-sdk.py
python3 scripts/test-iot-jitr-sdk.py
python3 scripts/test-storage-kms.py
```

- 로컬 CA와 테스트 키로 실제 브로커를 시작합니다. AWS 계정은 필요 없습니다. Boto3로 `iot`, `iot-data`, `iot-jobs-data` 요청에 서명하고 Paho로 인증서 접속과 MQTT 응답을 확인합니다. 단독 모드 재시작 후와 세 대 중 두 대가 살아 있을 때 데이터를 다시 읽습니다.
- `test-iot-sdk.py`는 결제 그룹, 리소스별 권한, 재시작 후 상태도 검증합니다. `AWS_CLI`에 CLI 절대 경로를 지정하면 CI와 같이 CLI로도 확인합니다. 자식 프로세스에는 셸의 AWS 프로필 대신 임시 키와 루프백 주소를 전달합니다.
- 프로비저닝은 사용자·고정 클레임, JSON·CBOR, CSR 발급, 토큰 재사용 거부와 재시작을 검사합니다. JITR/JITP는 등록 대기와 MQTT 허용을 구분하고 CA에 연결한 템플릿이 역할의 접두사 범위를 넘지 않는지 확인합니다.
- `test-storage-kms.py`는 로컬 HTTPS KMS와 botocore로 SigV4 서명을 검증합니다. 비공개 메시지를 발행하고 파일 내용을 검사한 뒤 재시작해 Retained 값을 확인합니다. 키 거부·누락이나 평문 설정으로 기존 저장소를 덮어쓸 수 없는지도 확인합니다.

## root 프로세스 확인

Linux `root-process` 작업은 PR이 아니라 `main`에 푸시했을 때 전용 GitHub VM에서 실행합니다. 빌드는 일반 사용자로 하고 선택한 프로세스 테스트와 저장소의 `mqextended`만 root로 실행합니다. Mosquitto는 root로 실행하지 않습니다.

실제 UID·GID, 환경 변수의 숫자 지정, 권한 전환 전후의 파일 접근을 확인합니다. 인증 파일을 읽지 못하면 준비되지 않아야 합니다. 데몬의 파일 디스크립터 전환, Unix 소켓, 종료 시 정리도 확인합니다. 임시 경로와 전용 PID 네임스페이스를 써서 PID 파일을 쓰기 전 장애가 나도 자식을 격리합니다.

일회용 Linux VM의 일반 사용자로 빌드하고 Cargo가 출력한 `Executable` 경로를 기록하세요.

```sh
cargo test --locked -p mqx-server --test process --no-run
```

**그 VM 안에서** root 셸의 `test_bin`에 기록한 절대 경로를 설정합니다.

```sh
env -i MQX_ROOT_PROCESS_SMOKE=1 \
  /usr/bin/timeout --kill-after=5s 90s \
  /usr/bin/unshare --fork --pid --mount-proc --kill-child -- \
  "$test_bin" --exact root_only_identity_mapping_and_privilege_drop_order
```

테스트 하나를 실행했는지 확인하세요. `MQX_ROOT_PROCESS_SMOKE`가 없으면 root 검사는 실행되지 않습니다. 일반 `nobody` 계정, UID·GID와 보조 그룹 변경 권한 및 전환한 프로세스의 `/proc` 디스크립터 접근이 필요합니다. UID와 GID 0만 매핑된 환경에서는 검증할 수 없습니다. 호스트 정책이나 계정을 바꾸지 말고 일회용 VM을 사용하세요.
