# Linux에 설치

이 문서는 Linux 서버 한 대에 MQExtended 브로커 하나를 설치합니다. 세 단계로 진행합니다.

1. 프로그램을 [빌드](#linux-브로커-빌드)하고 번들로 묶습니다.
2. 내 계정으로 실행해 [번들을 확인](#준비한-번들-확인)합니다. 이 단계는 건너뛰어도 됩니다.
3. 번들을 systemd 서비스로 [설치](#단독-linux-서비스-설치)합니다.

다른 경우에는 다음 문서를 보세요. 서버 여러 대를 묶으려면 [클러스터](../operate/cluster.md), 쓰던 Mosquitto를 바꾸려면 [Mosquitto에서 마이그레이션](migrate-from-mosquitto.md), 새 버전을 설치하려면 [업그레이드](../operate/upgrades.md)입니다.

## Linux 브로커 빌드

Rust 툴체인, C 컴파일러와 링커, `make`, `pkg-config`, OpenSSL 3.x 개발 헤더, CA 인증서가 필요합니다. Debian이나 Ubuntu의 패키지 이름은 `build-essential`, `pkg-config`, `libssl-dev`, `ca-certificates`입니다. CMake와 Mosquitto 빌드는 필요 없습니다. C 도구가 필요한 이유는 빌드 과정에서 `tikv-jemallocator`가 jemalloc을 컴파일하기 때문입니다.

프로그램을 빌드하세요.

```sh
cargo build --locked --release -p mqx-server --bin mqextended
target/release/mqextended --version
```

그런 다음 `./scripts/stage-linux.sh /path/to/new-bundle`로 번들을 만드세요. 이 스크립트는 릴리스 빌드를 다시 실행하고, 프로그램, 예제 JSON 설정, systemd 유닛, `SHA256SUMS` 파일을 새 디렉터리에 넣습니다. 상위 디렉터리는 있어야 하고 대상 디렉터리는 없어야 합니다. 번들 디렉터리는 통째로 옮길 수 있습니다. 번들 안의 유닛은 [단독 Linux 서비스 설치](#단독-linux-서비스-설치)에서 쓰는 경로를 기준으로 합니다.

지원하려는 가장 오래된 Linux에서, 또는 서버와 같은 배포판에서 빌드하세요. 프로그램은 실행되는 시스템의 C 라이브러리와 OpenSSL 3.x(`libssl.so.3`, `libcrypto.so.3`)를 불러옵니다. 락파일은 Rust 의존성만 고정하고 컴파일러나 시스템 라이브러리는 고정하지 않습니다. 나중에 같은 릴리스를 다시 빌드하려면 소스 리비전, `rustc -vV` 출력, 빌드 환경을 적어 두세요.

## 준비한 번들 확인

설치하기 전에 일반 사용자 계정으로 번들을 실행해 볼 수 있습니다. 저장소 루트에서 임시 디렉터리에 번들을 만드세요.

```sh
work=$(mktemp -d "$HOME/mqx-stage.XXXXXX")
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --version
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

systemd 유닛을 설치하지 않고 검사하세요. 아래에서 만드는 사본은 시작 명령만 번들 안을 가리키도록 바꾼 것입니다.

```sh
sed "s|^ExecStart=.*|ExecStart=\"$bundle/bin/mqextended\" -c \"$bundle/etc/mqextended.json\"|" \
    "$bundle/lib/systemd/system/mqextended.service" > "$work/mqextended-stage-check.service"
systemd-analyze verify "$work/mqextended-stage-check.service"
```

1024보다 큰 빈 포트(여기서는 28883)에서 브로커를 실행하세요. `jq`로 예제 설정 사본의 포트를 바꿉니다. 브로커에는 읽기 전용 설정 파일과 전용 작업 디렉터리를 줍니다. 이 디렉터리가 systemd가 만들어 줄 상태 디렉터리 역할을 합니다.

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

MQTT 클라이언트로 `127.0.0.1:28883`에 접속한 다음 Ctrl-C로 브로커를 멈추세요. 브로커가 정상적으로 종료하고 `test -s "$work/state/mqextended.db.mqx"`가 성공해야 합니다. 이렇게 하면 브로커가 권한 없는 사용자로도 파일을 읽고 쓸 수 있는지 확인됩니다. `systemd-analyze verify`는 유닛 파일만 검사하고, 실행 중인 서비스의 샌드박스는 검사하지 않습니다.

## 단독 Linux 서비스 설치

이 절차는 **새로** 설치할 때 씁니다. 다음 중 하나라도 이미 있으면(심볼릭 링크 포함) 멈추세요. `mqextended.service`, `mqextended` 사용자나 그룹, `/opt/mqextended`, `/etc/mqextended`, `/var/lib/mqextended`, `/var/lib/private/mqextended`입니다. 예제 설정의 포트가 비어 있는지도 확인하세요.

서버에는 systemd 245 이상과, 프로그램을 빌드할 때 쓴 것과 맞는 [런타임 라이브러리](#linux-브로커-빌드)가 있어야 합니다. 설치하기 전에 해시를 확인하세요. 다른 사람에게 번들을 받았다면 `SHA256SUMS`의 다이제스트를 믿을 수 있는 사본과 비교하세요. 번들 안의 파일로는 손상 여부만 알 수 있고, 번들의 출처는 확인할 수 없습니다.

`bundle`에 번들 경로를, `release`에 이 릴리스의 이름을 넣으세요. 이름에는 슬래시를 쓰지 않으며, 소스 커밋 해시 같은 값을 쓰면 됩니다. 서버에서 관리자 권한으로 실행하세요.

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

그런 다음 서비스를 시작하세요.

1. `sudo systemctl daemon-reload`를 실행합니다.
2. `sudo systemctl start mqextended.service`를 실행합니다.
3. `systemctl status mqextended.service`를 확인하고, 서버 안에서 MQTT 클라이언트로 접속해 봅니다.
4. 잘 동작하면 `sudo systemctl enable mqextended.service`로 부팅 시 자동 시작을 켭니다.

서비스용 계정과 전용 상태 디렉터리는 systemd가 만듭니다. 계정을 직접 만들거나 디렉터리 소유자를 바꾸지 마세요. 서비스는 root 소유인 `/etc/mqextended/mqextended.json`을 읽고, 데이터를 `/var/lib/mqextended` 아래의 `mqextended.db.mqx`에 저장합니다.

예제 설정은 익명 클라이언트를 받으므로 그 리스너는 루프백에만 두세요. 자격 증명과 TLS 키를 추가할 때는 파일을 누구나 읽을 수 있게 만들지 말고, 서비스만 읽을 수 있게 하세요.
