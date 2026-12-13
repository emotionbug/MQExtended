# 개발 환경

브로커부터 빌드하세요. 별도 Mosquitto 빌드는 [차등 테스트](testing.md#차등-테스트)나 [로컬 빌드 비교](../operate/performance.md#로컬-빌드-비교)를 할 때만 필요합니다.

## 빌드 도구

Debian·Ubuntu에서는 `build-essential`, `pkg-config`, `libssl-dev`, `cmake`와 [rustup](https://rustup.rs/)을 설치합니다. 저장소 루트에서 다음 명령을 실행합니다. [도구 버전 파일](../../../rust-toolchain.toml)에 Rust, Clippy와 rustfmt 버전이 지정되어 있습니다. 저장소의 `Cargo.lock`을 사용하세요.

```sh
rustup toolchain install
cargo build --locked -p mqx-server
target/debug/mqextended --version
```

- [로컬 MQTT 예제](../../../README.ko.md#db-없이-실행해-보기)를 실행해 보세요. 외부 인증 플러그인이 필요 없으면 빌드 명령에 `--no-default-features`를 붙입니다.
- [DB 테스트](testing.md#공유-db-테스트)는 PostgreSQL 서버 도구와 `pg_config`(Debian의 `postgresql`, `libpq-dev`)를 설치하고 일반 계정으로 실행합니다. 임시 인스턴스를 직접 만들기 때문에 시스템 서비스를 실행할 필요는 없습니다.
- [워크스페이스 구성](../internals/architecture.md#워크스페이스-구성), [테스트 명령](testing.md#명령), [코딩 규칙](coding-standards.md)을 참고하세요. 서버에 배포할 때는 [Linux 배포 파일](../install/linux.md#linux-브로커-빌드)을 준비합니다.

## 비교 대상 선택

| 비교 항목 | 필요한 빌드 |
| --- | --- |
| MQTT, 비밀번호 해시, 로컬 벤치마크 | 기본 Mosquitto 2.1.4 |
| WebSocket 전송 | 기본 및 `build-ws` |
| `$SYS` 또는 HTTP API | 기본 및 `build-http` |
| Dynamic Security | 기본 및 `build-plugins` |
| 외부 인증 | [auth-plug](#레거시-mosquitto-auth-plug)나 [go-auth](#mosquitto-go-auth)와 백엔드 테스트 환경 |

## Mosquitto 기준 빌드

차등 테스트는 실제 Mosquitto 2.1.4를 실행합니다. Mosquitto에는 줄 단위 설정을, MQExtended에는 [JSON](../operate/configuration.md)을 전달합니다. Mosquitto는 브로커만 빌드해도 CMake 패키지로 설치된 cJSON이 필요합니다. 플러그인 디렉터리는 SQLite도 필요합니다. `password_file`과 `acl_file`은 `WITH_PLUGINS`와 관계없이 `plugins/password-file`과 `plugins/acl-file`에서 브로커에 포함합니다.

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

결과는 `build/src/mosquitto`, `build/client/mosquitto_{pub,sub}`, `build/apps/mosquitto_passwd/mosquitto_passwd`에 있습니다. `MOSQUITTO_BUILD_DIR`에 `build/`를 지정하고 이식 기준이 되는 소스도 옆에 보관하세요.

### WebSocket

기본 빌드와 같은 셸에서 실행합니다. `mqx-ws` 차등 테스트는 Mosquitto의 내장 WebSocket 지원이 필요합니다.

```sh
export MOSQUITTO_WS_BUILD_DIR="$MOSQUITTO_SRC/build-ws"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_WS_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_WEBSOCKETS=ON -DWITH_WEBSOCKETS_BUILTIN=ON -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_PLUGINS=OFF -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_WS_BUILD_DIR" -j"$(nproc)"
```

### HTTP API

`$SYS`와 HTTP API 테스트에는 `WITH_HTTP_API=ON` 및 libmicrohttpd(`libmicrohttpd-dev`)가 필요합니다.

```sh
export MOSQUITTO_HTTP_BUILD_DIR="$MOSQUITTO_SRC/build-http"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_HTTP_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_HTTP_API=ON -DHTTP_API_DIR="$MOSQUITTO_SRC/www" -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_PLUGIN_PERSIST_SQLITE=OFF -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_HTTP_BUILD_DIR" -j"$(nproc)"
```

root 권한이 없으면 `apt download libmicrohttpd-dev libmicrohttpd12t64`로 받아 두 패키지를 `dpkg-deb -x`로 같은 디렉터리에 풉니다. `PKG_CONFIG_PATH`에 그 아래의 `usr/lib/x86_64-linux-gnu/pkgconfig`를 지정하고 라이브러리 디렉터리를 `-DCMAKE_BUILD_RPATH`에 추가하세요.

### Dynamic Security

플러그인과 `mosquitto_ctrl`이 필요합니다.

```sh
export MOSQUITTO_PLUGIN_BUILD_DIR="$MOSQUITTO_SRC/build-plugins"
cmake -S "$MOSQUITTO_SRC" -B "$MOSQUITTO_PLUGIN_BUILD_DIR" -DCMAKE_PREFIX_PATH="$reference/cjson-install" \
      -DWITH_PLUGINS=ON -DWITH_PLUGIN_PERSIST_SQLITE=OFF -DWITH_WEBSOCKETS=OFF -DWITH_DOCS=OFF -DWITH_TESTS=OFF \
      -DWITH_LIB_CPP=OFF -DWITH_CTRL_SHELL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$MOSQUITTO_PLUGIN_BUILD_DIR" -j"$(nproc)"
```

### 레거시 `mosquitto-auth-plug`

Ubuntu에서 `main`과 `universe`의 apt 인덱스를 갱신하고 `build-essential`, `cmake`, `git`, `patch`와 `libssl-dev`를 설치합니다. 일반 사용자와 공백이 없는 새 경로를 쓰세요. 스크립트는 백엔드 패키지를 설치하지 않고 압축만 푼 다음 MongoDB와 PSK를 뺀 기준 빌드를 만들고 사용할 환경 변수를 출력합니다.

```sh
bash scripts/auth-plug-reference.sh "$reference/auth-plug" > "$reference/auth-plug.env"
. "$reference/auth-plug.env"
cargo test --locked -p mqx-difftest --test auth_plug -- --ignored mosquitto_self
cargo build --locked -p mqx-server
cargo test --locked -p mqx-difftest --test auth_plug -- --ignored --skip mosquitto_self
```

첫 명령은 Mosquitto에서 각 시나리오를 두 번 실행합니다. 두 번째는 같은 설정으로 단독·다중 MQExtended와 MQTT, HTTP 통신을 비교합니다. MQExtended는 `auth-plug.so`를 불러오지 않고 이름으로 구현을 선택합니다. 테스트가 루프백 백엔드 서버를 시작하므로 root로 실행하지 마세요.

백엔드 자체를 비교할 때도 같은 환경을 사용합니다. `MONGOD`를 `mongod`의 절대 경로로 설정하세요. 아래 go-auth 스크립트로 구할 수 있습니다.

```sh
cargo test --locked -p mqx-extauth --test auth_plug_reference --test database_reference -- --ignored
```

### `mosquitto-go-auth`

위의 Mosquitto 2.1.4와 cJSON을 빌드하고 레거시 스크립트로 공통 DB 패키지를 풉니다. 두 스크립트 모두 일반 사용자로 공백 없는 새 디렉터리에서 실행하세요. go-auth 스크립트는 버전을 고정한 원본 `go-auth.so`와 `pw`를 빌드합니다. `PATH`에 Go 1.24 이상이 없으면 Linux x86-64와 ARM64에서 Go 1.24.11을 내려받아 체크섬을 검증합니다. MongoDB는 `MONGOD`를 사용하거나 Ubuntu 24.04용 8.2.3 묶음을 검증하고 풉니다.

원본 go-auth 클라이언트가 Redis 7 이상의 클러스터 메타데이터를 해석하지 못하므로 Redis 비교는 스크립트가 검증하고 빌드한 6.2.22를 사용합니다.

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

go-auth를 빌드하기 전에 `MOSQUITTO_BUILD_DIR`과 `MOSQUITTO_CJSON_INCLUDE`를 지정합니다. `MOSQUITTO_SRC`가 없으면 빌드 디렉터리 바로 위에서 소스를 찾습니다. 자체 테스트는 Mosquitto에서 각 시나리오를 두 번 실행합니다. 교차 테스트는 단독·다중 브로커와 MQTT 프레임, HTTP·JWT 요청, PostgreSQL·MariaDB·Redis 작업 수를 비교합니다. 로컬 테스트 서비스는 시스템에 설치하지 않습니다.

## 문서 갱신

평소에는 동작을 설명하는 **영문 원문**을 수정합니다. [목차](../README.md)나 [AWS IoT 목차](../aws-iot/README.md)에는 설명을 복사하지 말고 링크합니다. 예제를 해당 바이너리, 차트, SQL과 대조합니다.

한국어 문서는 **릴리즈할 때만** 갱신합니다. 직전 릴리즈 태그와 영문 README, `docs/`의 차이를 확인하고 `README.ko.md`와 `docs/ko/`의 대응 문서를 수정합니다. 파일 이동·추가·삭제도 반영합니다. 첫 릴리즈는 번역본 전체를 검토합니다. 상대 경로와 번역한 제목으로 연결되는 링크도 확인하세요.
