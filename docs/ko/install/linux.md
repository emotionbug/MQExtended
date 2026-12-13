# Linux에 설치하기

서버와 맞는 배포 파일을 사용하면 대상 장비에 Rust가 필요 없습니다. 제공하는 systemd 유닛은 브로커 한 대를 실행합니다. 서버를 추가할 때는 `node_id`를 다르게 지정하세요. 이미 설치했다면 [업그레이드](../operate/upgrades.md)를 따릅니다.

## 배포 파일 선택

| 대상 | 파일 또는 요구 사항 |
| --- | --- |
| 구형 glibc 포함 x86-64 | `mqextended-x86_64-linux-static.tar.gz` |
| ARM64(`aarch64`) | `mqextended-aarch64-linux-static.tar.gz` |
| ARMv7 하드 플로트(`armv7l`) | `mqextended-armv7-linux-static.tar.gz` |
| Oracle | CPU, libc, OpenSSL 3가 맞는 네이티브 빌드와 Oracle Instant Client Basic |

`uname -m`으로 CPU를 확인하세요. 정적 배포 파일은 musl과 OpenSSL을 포함하고 시스템 glibc에 링크하지 않습니다. glibc 2.12, 커널 `2.6.32-754.el6`인 CentOS 6.10 x86-64에서 발행·구독·종료를 확인했습니다. 실제 장비의 커널에서도 확인하세요. 제공한 유닛은 systemd 245 이상이 필요하지만 실행 파일 자체에는 필요하지 않습니다. 구형 환경은 일반 계정으로 `bin/mqextended -c /etc/mqextended/mqextended.json`을 실행하도록 프로세스 관리자를 설정하세요.

`-lite.tar.gz`에도 SQL, TLS, 파일 인증, Dynamic Security가 포함됩니다. `auth-plug`, `go-auth`, `mqext_kms.so`는 빠져 있어 해당 설정을 거부합니다. 신뢰하는 CA 인증서는 별도로 제공하세요. 포함된 라이브러리를 갱신하려면 바이너리를 교체합니다.

## 배포 파일 검증

[릴리즈](https://github.com/emotionbug/MQExtended/releases)에서 압축 파일과 `SHA256SUMS`를 받습니다. 개발용 x86-64 빌드는 신뢰하는 main CI의 `mqextended-x86_64-linux-static-<커밋>` 결과물을 쓰거나 [직접 빌드](#linux-브로커-빌드)하세요. 압축을 풀기 전에 외부에서 받은 신뢰할 수 있는 해시와 대조합니다. 묶음 안의 해시는 손상만 확인합니다.

```sh
sha256sum mqextended-x86_64-linux-static.tar.gz
tar -xzf mqextended-x86_64-linux-static.tar.gz
bundle=$(cd mqextended-x86_64-linux-static && pwd)
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
```

네이티브 빌드는 `bundle`을 절대 경로로 설정하고 마지막 두 검사를 실행하세요. 라이선스 고지는 함께 보관합니다.

## Linux 서비스 설치

**새로 설치할 때만** 사용하세요. `mqextended` 계정, 그룹, 유닛 또는 `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended`, `/var/lib/private/mqextended`가 이미 있으면 심볼릭 링크라도 중단하세요. `127.0.0.1:1883`이 비어 있어야 합니다.

### 1. 파일 설치

위의 `bundle` 값을 유지하고 `release`에 커밋 ID처럼 슬래시가 없는 고유 디렉터리 이름을 지정합니다. 같은 셸에서 실행하세요.

```sh
(
    set -eu
    : "${release:?set release}"
    cd "${bundle:?set bundle}"
    sha256sum --check --strict SHA256SUMS
    sudo mkdir -m 0755 /opt/mqextended /etc/mqextended
    sudo mkdir -m 0755 /opt/mqextended/releases "/opt/mqextended/releases/$release"
    sudo install -D -m 0755 bin/mqextended "/opt/mqextended/releases/$release/bin/mqextended"
    sudo install -m 0644 LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html "/opt/mqextended/releases/$release/"
    sudo install -m 0644 etc/mqextended.json /etc/mqextended/mqextended.json
    sudo install -m 0644 lib/systemd/system/mqextended.service /etc/systemd/system/mqextended.service
    sudo ln -s "releases/$release" /opt/mqextended/current
)
```

[유닛](../../../packaging/linux/mqextended.service)은 동적 계정과 전용 작업 디렉터리 `/var/lib/mqextended`를 만듭니다. 계정을 직접 만들거나 디렉터리 소유자를 변경하지 마세요. 서비스는 홈 디렉터리를 읽거나 `/etc`에 쓸 수 없습니다.

### 2. 저장 방식 선택

**기본 SQL 모드**: [예제 JSON](../../../packaging/linux/mqextended.json)은 PostgreSQL, `schema_mode: auto`, 노드 ID 1, `/etc/mqextended/database.conf`를 씁니다. [연결 파일](../operate/cluster.md#연결-파일)을 만들고 엔진, CA, ID를 맞추세요. [RDS IAM](../operate/cluster.md#aws)은 비밀번호를 뺍니다. DBA가 관리하면 [DDL을 먼저 적용](../reference/database.md)하고 `manual`을 사용합니다.

동적 계정에 전용 그룹으로 읽기 권한을 줍니다. 현재 디렉터리에 연결 파일을 준비하고 새 그룹을 만드는 예입니다.

```sh
sudo groupadd --system mqx-db
sudo install -o root -g mqx-db -m 0640 database.conf /etc/mqextended/database.conf
sudo install -d -m 0755 /etc/systemd/system/mqextended.service.d
printf '[Service]\nSupplementaryGroups=mqx-db\n' | sudo tee /etc/systemd/system/mqextended.service.d/database.conf >/dev/null
```

**DB를 쓰지 않을 때**: 연결 파일 대신 `shared_database` 객체 전체를 제거하고 최상위에 `"standalone": true`를 넣습니다. [로컬 저장](../operate/backup-and-restore.md#단독-브로커)은 `"persistence": true`로 켭니다. 기본 파일은 `/var/lib/mqextended/mosquitto.db.mqx`입니다. SQL 모드는 이 파일을 쓰지 않습니다.

### 3. 시작과 확인

```sh
sudo /opt/mqextended/current/bin/mqextended --test-config -c /etc/mqextended/mqextended.json
sudo systemctl daemon-reload
sudo systemctl start mqextended.service
systemctl status mqextended.service
sudo journalctl -u mqextended.service -n 50 --no-pager
```

root의 `--test-config`는 서비스 계정의 파일 권한이나 DB 로그인을 확인하지 않습니다. 브로커 계정으로 [스키마를 확인](../operate/cluster.md#연결-확인)하고 서버에서 Mosquitto 클라이언트로 테스트합니다.

```sh
mosquitto_pub -h 127.0.0.1 -t install/check -q 1 -r -m ok
mosquitto_sub -h 127.0.0.1 -t install/check -C 1 -W 5
mosquitto_pub -h 127.0.0.1 -t install/check -q 1 -r -n
```

`ok`가 나와야 합니다. 마지막 명령은 테스트 값을 지웁니다. 부팅 시 시작하려면 `sudo systemctl enable mqextended.service`를 실행하세요. 예제에는 진단 포트가 없습니다. 필요하면 [로컬 HTTP 리스너](../operate/monitoring.md#http-api)를 추가하세요. 외부 접속 전에 [TLS와 인증](../operate/configuration.md#클라이언트-접근-제어)을 설정하고 서버는 [한 대씩 추가](../operate/cluster.md#브로커-추가와-제거)합니다.

## 서비스 동작

- 유닛은 `Type=notify`, `Restart=on-failure`, `TimeoutStartSec=30min`, `WatchdogSec=5min`을 사용합니다. 시작 완료 시 `READY=1`을 보냅니다. 75초마다 로컬 생존 상태를 확인한 후 watchdog에 알립니다. 패닉이 나면 프로세스가 종료됩니다.
- Unix에서는 파일 디스크립터 소프트 한도를 상속한 하드 한도까지 올립니다. 유닛의 `LimitNOFILE`은 1048576입니다. 내부 작업과 HTTP 연결 몫은 별도로 확보합니다. 한도에 도달하면 새 연결은 대기열에서 기다립니다.
- 사용자 정의 유닛에서 root로 시작하면 일반적으로 JSON을 읽은 후 키와 인증 파일, 리스너를 열기 전에 `user`(기본 `mosquitto`)로 전환합니다. 숫자 `PUID`, `PGID`로 바꿀 수 있습니다. 전환 후 권한을 확인하세요. 제공한 유닛은 처음부터 일반 권한입니다.
- [설정 반영 방법](../operate/configuration.md#다시-읽기와-재시작)을 확인하세요. `systemctl daemon-reload`는 유닛을 다시 읽을 뿐 JSON은 읽지 않습니다.

## Linux 브로커 빌드

메모리가 부족한 장비 대신 **빌드용 컴퓨터**에서 준비하세요. [Rust 도구](../contributing/development.md#빌드-도구)를 설치한 Debian 또는 Ubuntu에서 x86-64 정적 파일을 만들려면 저장소 루트에서 새 출력 경로를 사용합니다.

```sh
sudo apt-get install build-essential musl-tools perl python3
rustup target add x86_64-unknown-linux-musl
./scripts/stage-linux.sh --static mqextended-x86_64-linux-static
tar -czf mqextended-x86_64-linux-static.tar.gz mqextended-x86_64-linux-static
```

ARM은 Rust 타깃을 설치하고 musl 1.2 크로스 컴파일러를 `PATH`에 추가한 뒤 `MQX_STATIC_TARGET`을 지정합니다. `aarch64-unknown-linux-musl`은 `aarch64-linux-musl-gcc`, `armv7-unknown-linux-musleabihf`는 `arm-linux-musleabihf-gcc`를 씁니다. [릴리즈 워크플로](../../../.github/workflows/release.yml)에 도구와 QEMU 검증 방법이 있습니다.

네이티브 빌드는 `build-essential`, `pkg-config`, `libssl-dev`, `python3`를 설치하고 `./scripts/stage-linux.sh mqextended-native`를 실행합니다. 대상에는 `libssl.so.3`와 `libcrypto.so.3`가 필요합니다. 두 방식 모두 출력 경로 앞에 `--lite`를 붙이면 작은 배포 파일을 만듭니다.
