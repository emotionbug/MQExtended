# 개발

MQExtended를 개발하고 테스트하는 데 필요한 툴체인을 설정하고 Mosquitto 기준 구현을 빌드하세요.

## 툴체인

rustup으로 안정 버전의 Rust를 설치하세요. `rust-toolchain.toml`은 채널을 고정하고 clippy와 rustfmt를 추가합니다. Ubuntu 패키지의 `rustc`에는 Cargo가 포함되지 않으므로 `rustc`가 이미 있어도 rustup을 설치하세요.

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal
export PATH="$HOME/.cargo/bin:$PATH"
```

## Mosquitto 기준 빌드

차등 테스트는 실제 Mosquitto 2.1.4를 실행합니다. 기준 구현은 여전히 Mosquitto의 줄 단위 설정을 사용하고, MQExtended는 [JSON](../operate/configuration.md)을 사용합니다. Mosquitto는 브로커만 빌드할 때도 cJSON이 CMake 패키지로 필요하고, 플러그인 디렉터리를 빌드하려면 SQLite가 필요합니다. 비교 대상인 `password_file`과 `acl_file` 지원 기능은 `WITH_PLUGINS`와 관계없이 `plugins/password-file`과 `plugins/acl-file`에서 브로커에 컴파일되므로 플러그인을 꺼도 됩니다.

```sh
reference="$HOME/mqx-reference"
mkdir -p "$reference/tmp"
export TMPDIR="$reference/tmp"
export MOSQUITTO_SRC="$reference/mosquitto"
export MOSQUITTO_BUILD_DIR="$MOSQUITTO_SRC/build"
export MOSQUITTO_CJSON_INCLUDE="$reference/cjson-install/include"

git clone --depth 1 https://github.com/DaveGamble/cJSON.git "$reference/cJSON"
cmake -S "$reference/cJSON" -B "$reference/cJSON/build" -DCMAKE_INSTALL_PREFIX="$reference/cjson-install" \
      -DENABLE_CJSON_TEST=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
cmake --build "$reference/cJSON/build" && cmake --install "$reference/cJSON/build"

git clone --depth 1 -b v2.1.4 https://github.com/eclipse-mosquitto/mosquitto.git "$MOSQUITTO_SRC"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_DOCS=OFF -DWITH_TESTS=OFF -DWITH_PLUGINS=OFF -DWITH_LIB_CPP=OFF \
      -DWITH_WEBSOCKETS=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_BUILD_DIR" -j"$(nproc)"
```

바이너리는 `build/src/mosquitto`, `build/client/mosquitto_{pub,sub}`, `build/apps/mosquitto_passwd/mosquitto_passwd`에 생성됩니다. `MOSQUITTO_BUILD_DIR`이 `build/`를 가리키도록 설정하세요. 소스 트리는 이식할 때도 기준으로 삼으므로 빌드와 함께 보관하세요.

`mqx-ws` 차등 테스트에는 Mosquitto의 내장 WebSocket 지원을 켠 두 번째 빌드가 필요합니다. `MOSQUITTO_WS_BUILD_DIR`이 이 빌드를 가리키도록 설정하세요.

```sh
export MOSQUITTO_WS_BUILD_DIR="$MOSQUITTO_SRC/build-ws"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_WS_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_WEBSOCKETS=ON -DWITH_WEBSOCKETS_BUILTIN=ON -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_PLUGINS=OFF -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_WS_BUILD_DIR" -j"$(nproc)"
```

`$SYS`와 HTTP API 차등 테스트에는 `WITH_HTTP_API=ON`으로 설정해 libmicrohttpd(`libmicrohttpd-dev`)를 링크하는 세 번째 빌드가 필요합니다. `MOSQUITTO_HTTP_BUILD_DIR`이 이 빌드를 가리키도록 설정하세요.

```sh
export MOSQUITTO_HTTP_BUILD_DIR="$MOSQUITTO_SRC/build-http"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_HTTP_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_HTTP_API=ON -DHTTP_API_DIR="$MOSQUITTO_SRC/www" -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_PLUGIN_PERSIST_SQLITE=OFF -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_HTTP_BUILD_DIR" -j"$(nproc)"
```

root 권한이 없으면 패키지를 설치하지 말고 압축을 푸세요. `apt download libmicrohttpd-dev libmicrohttpd12t64`로 다운로드한 뒤 `dpkg-deb -x`로 두 패키지를 같은 디렉터리에 풀고, `PKG_CONFIG_PATH`가 그 안의 `usr/lib/x86_64-linux-gnu/pkgconfig`를 가리키도록 설정하고, 그 안의 라이브러리 디렉터리를 `-DCMAKE_BUILD_RPATH`에 추가하세요.

Dynamic Security(동적 보안) 차등 테스트에는 플러그인과 `mosquitto_ctrl`을 포함하는 네 번째 빌드가 필요합니다. `MOSQUITTO_PLUGIN_BUILD_DIR`이 이 빌드를 가리키도록 설정하세요.

```sh
export MOSQUITTO_PLUGIN_BUILD_DIR="$MOSQUITTO_SRC/build-plugins"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_PLUGIN_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_PLUGINS=ON -DWITH_PLUGIN_PERSIST_SQLITE=OFF -DWITH_WEBSOCKETS=OFF -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_PLUGIN_BUILD_DIR" -j"$(nproc)"
```

### 레거시 `mosquitto-auth-plug`

Ubuntu에서 `main`과 `universe`의 apt 패키지 인덱스를 갱신하고 `build-essential`, `cmake`, `git`, `patch`, `libssl-dev`가 있는지 확인하세요. 일반 사용자로 스크립트를 실행하세요. 스크립트는 시스템 서비스를 설치하지 않고 백엔드 패키지를 다운로드해 압축을 풉니다. 또한 MongoDB와 PSK를 비활성화한 별도의 기준 구현을 빌드하고 이 테스트 바이너리에 사용할 환경 변수 설정을 출력합니다. 경로에 공백이 없는 새 디렉터리를 사용하세요.

```sh
bash scripts/auth-plug-reference.sh "$reference/auth-plug" > "$reference/auth-plug.env"
. "$reference/auth-plug.env"
cargo test --locked -p mqx-difftest --test auth_plug -- --ignored mosquitto_self
cargo build --locked -p mqx-server
cargo test --locked -p mqx-difftest --test auth_plug -- --ignored --skip mosquitto_self
```

첫 번째 테스트 명령은 각 시나리오를 Mosquitto에서 두 번 실행합니다. 두 번째 테스트 명령은 각 브로커의 형식에 맞춰 동등한 설정을 적용한 뒤, 단독 및 클러스터 모드의 MQExtended와 MQTT 및 HTTP 교환 내용을 비교합니다. MQExtended는 `auth-plug.so`를 로드하지 않고 이름으로만 인식합니다. 테스트 바이너리는 자체 루프백 백엔드 서버를 시작하므로 root로 실행하지 마세요.

백엔드 기준 구현 테스트도 같은 환경을 사용합니다. `MONGOD`를 `mongod` 실행 파일의 절대 경로로 설정하세요. 아래의 go-auth 스크립트로 실행 파일을 마련할 수 있습니다.

```sh
cargo test --locked -p mqx-extauth --test auth_plug_reference --test database_reference -- --ignored
```

### `mosquitto-go-auth`

위와 같이 Mosquitto 2.1.4와 cJSON을 빌드하고, 레거시 기준 구현 스크립트를 실행해 공용 데이터베이스 테스트 픽스처의 압축을 푸세요. 두 스크립트 모두 일반 사용자로 실행하세요. go-auth 스크립트는 버전이 고정된 업스트림 `go-auth.so`와 `pw`를 빌드합니다. `PATH`에 Go 1.24 이상이 없으면 Linux x86-64 또는 ARM64에서 Go 1.24.11을 다운로드하고 체크섬을 검증합니다. 또한 체크섬을 검증한 Ubuntu 24.04용 MongoDB 8.2.3 tarball의 압축을 풉니다. `MONGOD`가 설정돼 있으면 대신 해당 실행 파일을 사용합니다. 경로에 공백이 없는 새 디렉터리를 사용하세요.

Redis 클러스터 기준 구현 테스트는 스크립트가 빌드한, 체크섬을 검증한 Redis 6.2.22 서버를 사용합니다. 업스트림 go-auth의 Redis 클라이언트는 Redis 7 이상이 반환하는 확장 클러스터 메타데이터를 파싱할 수 없습니다.

```sh
bash scripts/go-auth-reference.sh "$reference/go-auth" > "$reference/go-auth.env"
. "$reference/auth-plug.env"
. "$reference/go-auth.env"
cargo test --locked -p mqx-difftest --test go_auth -- --ignored mosquitto_self
cargo build --locked -p mqx-server --all-features
cargo test --locked -p mqx-difftest --test go_auth -- --ignored --skip mosquitto_self
cargo test --locked -p mqx-extauth --test goauth_http -- --ignored
cargo test --locked -p mqx-extauth --test goauth_databases -- --ignored
```

go-auth를 빌드하기 전에 `MOSQUITTO_BUILD_DIR`과 `MOSQUITTO_CJSON_INCLUDE`를 설정하세요. `MOSQUITTO_SRC`가 설정되지 않았으면 스크립트는 빌드 디렉터리의 상위에서 Mosquitto 소스 트리를 찾습니다. 자체 비교 테스트는 각 시나리오를 Mosquitto에서 두 번 실행합니다. 교차 비교 테스트는 MQTT 프레임, HTTP/JWT 요청, PostgreSQL, MariaDB, Redis의 작업 횟수를 단독 및 클러스터 모드의 MQExtended와 비교합니다. 테스트는 시스템 서비스를 설치하지 않고 로컬 테스트용 서비스를 시작합니다.

## 명령

[Linux 브로커 빌드](../install/linux.md#linux-브로커-빌드)의 절차에 따라 릴리스 바이너리를 빌드하고 번들을 준비하세요.

검사 방법은 [테스트](testing.md#명령)를 참고하세요. 워크스페이스 전체의 린트 설정은 저장소 루트의 `Cargo.toml`에 있으며, 각 크레이트는 `[lints] workspace = true`로 이 설정을 사용합니다.

## 마일스톤

프로젝트는 네 단계로 만들었습니다. 각 단계는 테스트(단위 테스트, 동등성 표, Mosquitto와 비교하는 차등 테스트)를 통과하고 커밋하면 끝났습니다.

| 마일스톤 | 범위 | 완료 조건 |
| --- | --- | --- |
| M1 기반 | `mqx-topic`, `mqx-codec`, `mqx-auth` | MQExtended 크레이트가 Mosquitto의 토픽 단위 테스트, `mosquitto_passwd` 테스트 벡터, 실제 `mosquitto_pub` 세션을 모두 통과합니다. |
| M2 단일 노드 브로커 | 세션, QoS 0/1/2, retained 메시지, Will 메시지, Keep Alive, 세션 인계, 브로커 설정과 TCP 및 TLS를 지원하는 `mqx-server` | 실제 `mosquitto_pub`/`mosquitto_sub` 시나리오가 MQExtended와 Mosquitto에서 같은 결과를 냅니다. |
| M3 클러스터 | Raft로 복제하는 브로커 상태, 각 노드가 자체적으로 상태를 적용할 때 수행하는 전달, 노드 간 세션 인계, 노드 리스와 노드 손실 시의 Will 메시지, 복제하는 영속 인박스 | 클라이언트를 노드 세 개에 분산해도 37개 차등 시나리오의 결과가 Mosquitto와 바이트 단위로 일치합니다. 노드를 강제 종료해도 구독, retained 메시지, 큐에 쌓인 메시지가 유지됩니다. |
| M4 BifroMQ 동등성 | WebSocket, PROXY 프로토콜 및 Unix 소켓 리스너, MQTT 5, 노드 간 상호 TLS(mTLS), 빠른 발행 경로, 동적 멤버십, `$SYS` 트리와 Mosquitto의 HTTP API, 메트릭과 클러스터 상태, 브리지, 영속화와 `mosquitto.db` 가져오기, 내장 Dynamic Security, 프로세스 동작(systemd, 권한, 시그널) | 모든 기능이 차등 시나리오에서 Mosquitto와 일치합니다. 운영자는 Mosquitto와 같은 모니터링 기능에 더해 클러스터 상태도 확인할 수 있습니다. 운영 중인 Mosquitto 배포는 상태를 유지한 채 이전할 수 있습니다. |
