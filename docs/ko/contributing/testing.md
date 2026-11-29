# 테스트

클라이언트나 운영자가 관찰하는 동작을 테스트하세요. MQExtended에서는 거의 항상 ‘Mosquitto 2.1.4가 하는 동작’을 뜻하므로 Mosquitto 자체가 가장 확실한 근거입니다.

## 테스트 계층

| 계층 | 검증 내용 | 예 |
| --- | --- | --- |
| 동등성 표 | 이식한 코드가 Mosquitto의 자체 단위 테스트에서 기대하는 값을 반환합니다. | `test/unit/libcommon/topic_test.c`에서 추출한 `crates/mqx-topic/tests/mosquitto_topic_test.rs` |
| 도구 테스트 벡터 | Mosquitto 도구가 기록한 데이터를 읽을 수 있습니다. | `mqx-auth` 테스트의 `mosquitto_passwd` 해시 |
| 단위 테스트 | 동등성 규칙이나 경계 사례 하나를 담당 코드에서 검증합니다. | ACL 검사 순서, `strtok`의 특이 동작 |
| 속성 기반 테스트 | 생성된 입력에 대해 왕복 변환, 패닉 발생 방지, 기준 모델과의 일치 같은 불변 조건을 확인합니다. | 코덱 인코딩→디코딩, 토픽 매처와 레벨 기반 모델의 비교 |
| 차등 테스트 | 실제 Mosquitto 바이너리와 MQExtended가 실행 중인 시나리오에서 같은 동작을 보입니다. | 코덱과 `mosquitto_pub` 비교, `mqx-difftest` 브로커 시나리오 |
| 클러스터 장애 테스트 | 노드가 종료되거나 재시작되거나 리더 자격을 잃어도 MQTT의 보장이 유지됩니다. | `mqx-difftest` 장애 조치 테스트, `mqx-cluster` 통합 테스트 |
| 프로세스 및 전송 테스트 | 바이너리와 소켓이 운영 한계를 준수합니다. | systemd 워치독 알림, 상속된 파일 디스크립터 한도, TCP keepalive를 검사하는 `mqx-server` 테스트 |

각 테스트의 이름에는 회귀가 발생했을 때 클라이언트가 볼 실패를 명시하세요. 기본값, 그대로 되돌려 준 값, 문구는 단언하지 마세요.

## 동등성 표

Mosquitto의 테스트 모음에서 사례를 추출하고 다시 손으로 입력하지 마세요. 테스트 맨 위에 어느 파일에서 추출했는지 적으세요. 기준 구현의 버전이 바뀌면 원본 파일에서 다시 생성하세요. 테스트를 통과시키려고 사례를 손으로 수정하지 마세요.

## 차등 테스트

차등 테스트에는 Mosquitto 기준 구현 바이너리가 필요하며, 기본적으로 `#[ignore]`가 적용됩니다.

| 변수 | 가리키는 대상 |
| --- | --- |
| `MOSQUITTO_BUILD_DIR` | Mosquitto 2.1.4 빌드 디렉터리(`src/mosquitto`, `client/mosquitto_{pub,sub}`, `apps/mosquitto_passwd/`) |
| `MOSQUITTO_WS_BUILD_DIR` | `mqx-ws`용으로 `WITH_WEBSOCKETS=ON`을 설정한 두 번째 Mosquitto 빌드 |
| `MOSQUITTO_HTTP_BUILD_DIR` | `$SYS` 및 HTTP API 시나리오용으로 `WITH_HTTP_API=ON`을 설정한 세 번째 빌드 |
| `MOSQUITTO_PLUGIN_BUILD_DIR` | `mosquitto_ctrl`로 구동하는 Dynamic Security (동적 보안) 시나리오용으로 `WITH_PLUGINS=ON`을 설정한 네 번째 빌드 |
| `MQEXTENDED_BIN` | 테스트할 `mqextended` 바이너리. 기본값은 `target/debug/mqextended`입니다. |

```sh
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build cargo test -p <crate> -- --ignored
```

차등 테스트에 필요한 바이너리가 없으면 테스트가 실패해야 합니다. 아무 알림 없이 통과해서는 안 됩니다. [개발](development.md#mosquitto-기준-빌드)의 설명에 따라 기준 구현을 빌드하세요.

브로커 동작은 `mqx-difftest`로 비교합니다. 각 시나리오는 MQTT 패킷을 직접 다루는 클라이언트(`mqx-codec` 기반, v3과 v5)용 스크립트입니다. 테스트 픽스처는 기준 구현 바이너리에 Mosquitto의 줄 단위 설정을, MQExtended에는 동등한 [JSON 설정](../operate/configuration.md)을 제공합니다. 동등성 시나리오는 세 가지 비교를 수행합니다.

| 테스트 이름의 접미사 | 시나리오 실행 대상 | 충족해야 할 조건 |
| --- | --- | --- |
| `mosquitto_self` | Mosquitto에서 두 번 | 교환 기록이 일치합니다. 즉, 시나리오가 결정적입니다. |
| `cross_broker` | Mosquitto와 단독 `mqextended` | 패킷 ID, 플래그, 속성까지 포함해 교환 기록이 일치합니다. |
| `cross_cluster` | Mosquitto와 3노드 `mqextended` 클러스터. 클라이언트는 라운드 로빈으로 배치합니다. | 교환 기록이 일치합니다. |

자동 생성한 클라이언트 ID와 시계에 따라 달라지는 만료 값만 형식을 확인한 뒤 정규화합니다. 클라이언트 간 순서를 보장해야 하는 시나리오는 타이밍에 의존하지 않고 확인 응답을 기다립니다. Mosquitto의 `test/broker/*.py`에서 새 시나리오를 찾고 출처 파일을 명시하세요.

의도적 차이가 있다면 다른 패킷을 무시하지 말고 각 브로커가 보내는 내용을 단언하세요. retained 메시지 만료 시나리오는 1분 주기의 정리 작업이 실행될 때까지 기다린 뒤, 실제 Mosquitto와 두 MQExtended 모드에서 저장된 retained 메시지의 전달 순서, `$root/#`, `$root`에 대한 정확 일치 구독을 확인합니다.

각 차등 테스트 바이너리는 동시에 최대 두 개의 실제 Raft 클러스터를 실행합니다. 클러스터의 WAL이 테스트 디스크를 공유하기 때문입니다. 단독 브로커 테스트와 Mosquitto 테스트는 여전히 병렬로 실행됩니다. 프로토콜을 비교할 때는 프로덕션의 선출 및 리스 타이머를 사용합니다. 장애 감지를 측정하는 테스트에서만 리스를 줄입니다. 시나리오 중에 CONNECT가 거부되거나, 예기치 않은 EOF가 발생하거나, 패킷이 누락되면 재시도 없이 테스트가 실패합니다.

장애 조치 테스트에 대응하는 Mosquitto 테스트는 없습니다. 노드를 강제 종료(SIGKILL)하고 재시작하면서 MQTT의 보장을 직접 확인합니다. 영속 큐와 DUP 재전송이 유지되고, 손실된 노드의 Will 메시지는 한 번만 발행되며, retained 메시지와 구독은 유지되고, 노드 간 세션 인계가 동작하며, 리더를 잃은 뒤 발행이 재개되어야 합니다.

동등성 계약에 포함되지 않는 동작은 기준 구현 바이너리 없이 테스트하세요. 클러스터 테스트는 로컬 Raft의 정상 여부가 리더에 의존하지 않는지 확인합니다. `mqx-extauth`의 `backend_liveness` 테스트는 연결되어 있지만 응답하지 않는 백엔드 때문에 작업이 멈추지 않는지 확인합니다.

`auth_plug`와 `go_auth` 시나리오는 실제 백엔드 서버를 사용해, 실제 `auth-plug.so` 또는 `go-auth.so`를 로드한 Mosquitto와 MQExtended의 [이식 구현](../security/auth-plugins.md)을 비교합니다. 교환 기록뿐 아니라 백엔드가 받은 모든 HTTP 및 JWT 요청을 중복까지 포함해 비교하고, PostgreSQL, MariaDB, Redis의 작업 횟수도 비교합니다. 캐시를 끄면 플러그인이 검사마다 한 번씩 요청하므로 요청 횟수도 계약에 포함됩니다. 스크립트가 끝나자마자 요청을 읽어 비교합니다. 아무 응답도 없는 상태로 시나리오를 끝내지 말고, 시작한 모든 검사에서 메시지 전달처럼 관찰 가능한 결과를 확인한 뒤 끝내세요. `mqx-extauth` 기준 구현 테스트는 브로커 아래 계층에서 gRPC를 비롯한 백엔드를 개별적으로 비교합니다. 먼저 기준 구현을 빌드하세요([개발](development.md#레거시-mosquitto-auth-plug)).

### 클라이언트 SDK 상호 운용성

`client_sdks`는 수정하지 않은 클라이언트 라이브러리로 Mosquitto 2.1.4, 단독 MQExtended, 3노드 MQExtended 클러스터를 테스트합니다. 클러스터 테스트에서는 발행자와 구독자가 서로 다른 노드에 연결합니다.

| 클라이언트 | 전송 | 시나리오 |
| --- | --- | --- |
| [Eclipse Paho Python 2.2.0](https://pypi.org/project/paho-mqtt/2.2.0/) | TCP | MQTT 3.1 retained 메시지의 QoS 2, MQTT 3.1.1 세션 재개 후 오프라인 중 쌓인 메시지 전달, 바이너리 Correlation Data를 사용한 MQTT 5 요청/응답 |
| MQTT.js 5.16.1 | TCP 및 WebSocket | MQTT 3.1.1 QoS 2, MQTT 5 일괄 구독, No Local, Retain As Published, 반복되는 User Properties, 요청/응답 |

`PATH`에 Python 3.9 이상과 Node.js 24가 있는 상태에서 저장소 루트에서 실행하세요.

```sh
python3 -m venv "$HOME/mqx-reference/venv"
. "$HOME/mqx-reference/venv/bin/activate"
python3 -m pip install --require-hashes --only-binary=:all: -r crates/mqx-difftest/tests/clients/requirements.txt
npm ci --prefix crates/mqx-difftest/tests/clients --ignore-scripts --no-audit --no-fund
cargo build --locked -p mqx-server
MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build MOSQUITTO_WS_BUILD_DIR=$HOME/mqx-reference/mosquitto/build-ws \
  cargo test --locked -p mqx-difftest --test client_sdks -- --ignored
```

이 테스트는 표에 나열된 클라이언트 동작을 검증하며 프로토콜 준수 여부 전반을 검증하지는 않습니다. [표준과 릴리스 범위](../reference/mosquitto-compatibility.md#표준과-릴리스-범위)는 정식으로 공개된 MQTT 사양을 초안 및 애플리케이션 프로필과 구분합니다.

[AWS IoT HTTPS 엔드포인트](../aws-iot/endpoint.md)를 테스트하려면 `mqextended`를 빌드한 뒤 Python 가상 환경에서 다음을 실행하세요.

```sh
python3 -m pip install --require-hashes --only-binary=:all: -r scripts/test-iot-sdk-requirements.txt
python3 scripts/test-iot-sdk.py
python3 scripts/test-iot-provisioning-sdk.py
python3 scripts/test-iot-jitr-sdk.py
python3 scripts/test-storage-kms.py
```

스크립트는 임시 JSON 설정, 로컬 TLS 인증 기관(CA), 가짜 자격 증명으로 실제 브로커를 시작합니다. Boto3는 `iot`, `iot-data`, `iot-jobs-data` 요청에 서명합니다. Paho는 발급된 인증서를 사용하고 실제 MQTT 메시지를 전달받으면 확인 응답을 보냅니다. SDK 테스트는 단독 브로커를 재시작한 뒤, 그리고 3노드 클러스터에서는 살아남은 두 멤버를 통해 각각 기존에 기록한 값을 다시 읽습니다. 프로비저닝 테스트는 신뢰할 수 있는 사용자 클레임과 정적 클레임, JSON과 CBOR, CSR 발급, 토큰 재사용 거부, 재시작을 검증합니다. 두 스크립트 모두 AWS 계정이 필요하지 않습니다.

AWS CLI로도 상태를 다시 읽으려면 `test-iot-sdk.py`를 실행하기 전에 `AWS_CLI`를 CLI 실행 파일의 절대 경로로 설정하세요. CI는 이 경로도 테스트합니다. 자식 CLI 프로세스에는 현재 셸의 AWS 프로필이 아닌 임시 자격 증명과 명시적인 루프백 엔드포인트가 전달됩니다.

`test-iot-sdk.py`는 결제 그룹 멤버십, 리소스로 범위를 제한한 권한 항목(grant), 재시작 후 상태 유지도 검증합니다. JITR/JITP 테스트는 등록 대기 상태와 MQTT 인가를 구분하고, CA에 바인딩된 템플릿으로 새 디바이스를 등록할 수는 있지만 프로비저닝 역할에 허용된 접두사 범위 밖의 사물(Thing)은 클레임할 수 없음을 확인합니다. 두 테스트 모두 AWS에 접속하지 않습니다.

`test-storage-kms.py`는 루프백 HTTPS KMS 테스트 픽스처를 사용하며, 브로커가 외부로 보내는 요청의 SigV4 서명을 botocore로 독립적으로 확인합니다. 비공개 MQTT 메시지를 발행하고 단독 모드와 Raft의 스토리지 바이트를 확인한 뒤, 재시작하여 retained 페이로드를 읽습니다. 키 접근이 거부되거나 키가 없거나 평문으로 다운그레이드해도 저장소를 덮어쓸 수 없는지 검증합니다.

## root 프로세스 스모크 테스트

Linux `root-process` 작업은 풀 리퀘스트가 아니라 `main`에 푸시한 뒤 GitHub가 호스팅하는 전용 VM에서 실행됩니다. 러너 사용자로 빌드한 뒤, 선택한 프로세스 테스트와 저장소에서 빌드한 `mqextended`만 root로 실행합니다. Mosquitto 기준 구현 바이너리는 root로 실행하지 않습니다.

스모크 테스트는 브로커의 실제 UID와 GID, 환경 변수의 숫자 재정의 값, 권한을 낮추기 전후의 파일 권한을 확인합니다. 읽을 수 없는 자격 증명이 있으면 준비 상태에 도달하지 않고, 분리된 데몬이 파일 디스크립터를 리디렉션하며 Unix 소켓에서 요청을 처리하고 종료 시 정리하는지 확인합니다. 파일과 소켓은 임시 디렉터리에 둡니다. PID 파일을 쓰기 전에 시작에 실패하더라도 분리된 자식 프로세스는 모두 격리된 PID 네임스페이스 안에 남습니다.

일회용 Linux VM에서 재현하려면 먼저 권한이 없는 일반 사용자로 빌드하세요. Cargo가 출력하는 `Executable` 경로를 기록해 두세요.

```sh
cargo test --locked -p mqx-server --test process --no-run
```

**그 VM 안에서** root 셸을 열고 `test_bin`을 해당 절대 경로로 설정해 다음을 실행하세요.

```sh
env -i MQX_ROOT_PROCESS_SMOKE=1 \
  /usr/bin/timeout --kill-after=5s 90s \
  /usr/bin/unshare --fork --pid --mount-proc --kill-child -- \
  "$test_bin" --exact root_only_identity_mapping_and_privilege_drop_order
```

테스트 하네스에서 테스트 하나가 실행되는지 확인하세요. `MQX_ROOT_PROCESS_SMOKE`가 없으면 root 검사를 실행하지 않습니다. 스모크 테스트에는 root가 아닌 `nobody` 계정, UID/GID 변경 및 보조 그룹, 권한을 낮춘 프로세스의 `/proc` 디스크립터에 대한 접근이 필요합니다. UID/GID 0만 매핑하는 루트리스 네임스페이스에서는 이를 테스트할 수 없습니다. 테스트를 실행하려고 호스트의 정책이나 계정을 바꾸지 말고 일회용 러너를 사용하세요.

## 명령

```sh
cargo test -p <crate>                     # while working
cargo test --workspace                    # before a milestone commit
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

CI는 `Cargo.lock`을 기준으로 서식, 린트, 테스트를 검사합니다. 차등 테스트 작업은 Mosquitto 기준 구현을 빌드하고 캐시합니다. `linux-bundle`은 릴리스를 설치하지 않고 준비해 검증합니다. `main`에 대한 신뢰된 푸시에서는 `root-process`가 권한 및 데몬 스모크 테스트를 별도로 실행합니다. `mqx-bench`의 기본적으로 건너뛰는 테스트에는 릴리스 빌드가 필요하며, 이 테스트는 로컬에서 실행됩니다.
