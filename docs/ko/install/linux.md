# Linux에 설치

Linux 릴리스 번들을 빌드하고 확인한 다음 MQExtended를 단독 systemd 서비스로 설치하세요. 클러스터를 설정하려면 [클러스터](../operate/cluster.md)를 따르세요. 기존 Mosquitto 배포를 교체하려면 [Mosquitto에서 마이그레이션](migrate-from-mosquitto.md)을 따르세요. 이미 MQExtended를 운영 중이라면 [업그레이드](../operate/upgrades.md)를 따르세요.

## Linux 브로커 빌드

네이티브 Rust 툴체인, C 컴파일러와 링커, `make`, `pkg-config`, OpenSSL 3.x 개발 헤더, CA 인증서를 설치하세요. Linux 브로커는 `tikv-jemallocator`를 통해 C 소스로 jemalloc을 빌드합니다. Debian과 Ubuntu에서 필요한 빌드 패키지는 `build-essential`, `pkg-config`, `libssl-dev`, `ca-certificates`입니다. 브로커를 빌드하는 데 CMake나 Mosquitto 빌드는 필요하지 않습니다.

```sh
cargo build --locked --release -p mqx-server --bin mqextended
target/release/mqextended --version
```

`./scripts/stage-linux.sh /path/to/new-bundle`을 실행하면 현재 Linux 대상용 릴리스 빌드를 잠금 파일을 사용해 다시 수행하고, 실행 파일, 예제 JSON 설정, systemd 유닛, `SHA256SUMS`를 번들에 담습니다. 상위 디렉터리는 미리 만들어 두세요. 대상 경로가 이미 있으면 스크립트가 작업을 중단합니다. 결과는 디렉터리째 옮길 수 있습니다. 유닛은 [단독 Linux 서비스 설치](#단독-linux-서비스-설치)에 나온 경로를 사용합니다.

지원할 Linux 사용자 공간 중 가장 오래된 환경이나 실제 배포에 사용할 배포판에서 빌드하세요. 실행 파일은 동적으로 링크되므로 호환되는 C 런타임과 OpenSSL 3.x 런타임(`libssl.so.3`, `libcrypto.so.3`)이 필요합니다. 잠금 파일은 Cargo 종속성만 고정하며 네이티브 툴체인이나 라이브러리는 고정하지 않습니다. 릴리스를 재현할 수 있도록 소스 리비전, `rustc -vV` 출력, 빌드 환경을 기록하세요.

## 준비한 번들 확인

저장소 루트에서 일반 사용자로 임시 디렉터리에 번들을 준비하세요.

```sh
work=$(mktemp -d "$HOME/mqx-stage.XXXXXX")
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

유닛을 설치하지 않고 검증하세요. 이 임시 사본에서는 실행 경로만 번들 내부를 가리킵니다.

```sh
sed "s|^ExecStart=.*|ExecStart=\"$bundle/bin/mqextended\" -c \"$bundle/etc/mqextended.json\"|" \
    "$bundle/lib/systemd/system/mqextended.service" > "$work/mqextended-stage-check.service"
systemd-analyze verify "$work/mqextended-stage-check.service"
```

특별한 권한이 필요 없는 빈 포트를 고르세요(아래 예에서는 28883). `jq`로 번들에 담긴 예제의 리스너 포트를 바꾸세요. 그런 다음 읽기 전용 JSON 파일을 사용하고 systemd의 상태 디렉터리 대신 전용 작업 디렉터리에서 브로커를 실행하세요.

```sh
mkdir -m 0700 "$work/state"
jq '.listeners[0].port = 28883' "$bundle/etc/mqextended.json" > "$work/smoke.json"
chmod 0444 "$work/smoke.json"
(
    cd "$work/state" || exit
    umask 077
    unset MOSQUITTO_PERSISTENCE_LOCATION UMASK_SET NOTIFY_SOCKET
    exec "$bundle/bin/mqextended" -c "$work/smoke.json"
)
```

로컬 MQTT 클라이언트를 `127.0.0.1:28883`에 연결한 다음 Ctrl-C로 브로커를 중지하세요. 브로커가 정상 종료되고 `test -s "$work/state/mqextended.db.mqx"`가 성공하는지 확인하세요. 이 절차는 브로커가 일반 사용자 권한으로 파일에 접근할 수 있는지 확인합니다. `systemd-analyze verify`는 유닛을 검증하며, 실행 중인 서비스의 샌드박스는 검증하지 않습니다.

## 단독 Linux 서비스 설치

이 절차는 systemd 서비스를 **새로** 설치하려는 경우에만 수행하세요. `mqextended.service`, `mqextended` 사용자 또는 그룹, `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended`, `/var/lib/private/mqextended` 중 하나라도 이미 있으면(심볼릭 링크 포함) 진행하지 마세요. 서비스를 시작하기 전에 예제에서 사용하는 포트가 비어 있는지 확인하세요.

systemd 245 이상과 [호환되는 런타임 라이브러리](#linux-브로커-빌드)가 설치된 호스트를 사용하세요. 설치 전에 해시를 확인하세요. 다른 사람에게 받은 번들이라면 `SHA256SUMS`의 해시를 신뢰할 수 있는 사본의 해시와 대조하세요. 번들에 동봉된 매니페스트로 손상 여부는 확인할 수 있지만 출처는 인증할 수 없습니다.

`bundle`에는 준비한 번들의 경로를, `release`에는 소스 커밋 해시처럼 슬래시가 없는 고유한 디렉터리 이름을 지정하세요. 다음 명령은 배포 대상 호스트에서 관리자 권한으로만 실행하세요.

```sh
(
    set -eu
    cd "$bundle"
    sha256sum --check --strict SHA256SUMS
    sudo mkdir -m 0755 /opt/mqextended /etc/mqextended
    sudo mkdir -m 0755 /opt/mqextended/releases "/opt/mqextended/releases/$release"
    sudo install -D -m 0755 bin/mqextended "/opt/mqextended/releases/$release/bin/mqextended"
    sudo install -m 0644 etc/mqextended.json /etc/mqextended/mqextended.json
    sudo install -m 0644 lib/systemd/system/mqextended.service /etc/systemd/system/mqextended.service
    sudo ln -s "releases/$release" /opt/mqextended/current
)
```

`sudo systemctl daemon-reload`를 실행한 뒤 `sudo systemctl start mqextended.service`를 실행하세요. `systemctl status mqextended.service`로 상태를 확인하고 로컬 MQTT 클라이언트를 연결해 보세요. 그 뒤 부팅 시 자동 시작을 원하면 `sudo systemctl enable mqextended.service`를 실행하세요.

systemd가 일반 권한 계정과 서비스 전용 쓰기 가능한 상태 디렉터리를 제공합니다. 계정을 직접 만들거나 상태 디렉터리의 소유권을 변경하지 마세요. 서비스는 root 소유의 `/etc/mqextended/mqextended.json`을 읽고, systemd가 관리하는 상태 경로인 `/var/lib/mqextended` 아래에 `mqextended.db.mqx`를 저장합니다. 익명 리스너는 루프백에만 두세요. 다른 설정을 사용한다면 서비스에는 자격 증명과 TLS 키에 접근할 권한을 주되, 모든 사용자가 비밀 파일을 읽을 수 있게 하지는 마세요.
