# MQExtended

MQExtended는 Mosquitto 자리에 그대로 넣어 쓸 수 있는 MQTT 브로커입니다. 여러 대를 함께 실행하면 한 대가 멈춰도 서비스가 계속됩니다.

[English](README.md)

## 왜 쓰나요

- **클라이언트를 바꾸지 않습니다.** Mosquitto 2.1.4와 같게 동작하므로 기기와 앱이 그대로 접속합니다. 몇 가지 [다른 점](docs/ko/reference/mosquitto-compatibility.md)은 문서에 적어 두었습니다.
- **Mosquitto 파일을 그대로 씁니다.** 비밀번호 파일, ACL 파일, Dynamic Security 파일, `mosquitto.db`를 읽습니다. 브로커 설정만 `mosquitto.conf`에서 [JSON 파일](docs/ko/operate/configuration.md)로 옮기면 됩니다.
- **한 대가 멈춰도 됩니다.** 브로커 세 대를 주소 하나 뒤에 두세요. 클라이언트는 어느 브로커에나 접속할 수 있습니다. 한 대가 멈춰도 세션, 구독, retained 메시지, 쌓여 있던 메시지는 그대로 남습니다. [클러스터](docs/ko/operate/cluster.md)를 참고하세요.
- **브로커 기본 기능을 갖췄습니다.** TCP, TLS, WebSocket, Unix 소켓으로 MQTT 3.1, 3.1.1, 5를 지원합니다. 브리지, 영속화, `$SYS` 토픽도 있고, Mosquitto에서 많이 쓰는 [인증 플러그인](docs/ko/security/auth-plugins.md)도 들어 있습니다.
- **운영에 필요한 것이 들어 있습니다.** Prometheus 메트릭, 상태 확인, 한 대씩 진행하는 [업그레이드](docs/ko/operate/upgrades.md), Kubernetes용 Helm 차트를 제공합니다.
- **AWS 연동은 켤 때만 동작합니다.** [AWS KMS 키로 서명한 토큰](docs/ko/security/kms-signed-connect.md)으로 로그인하거나, AWS IoT SDK와 기기에 [AWS IoT API](docs/ko/aws-iot/README.md) 일부를 제공할 수 있습니다.

## 실행해 보기

Rust, C 컴파일러, `make`, `pkg-config`, OpenSSL 3 헤더가 필요합니다. Debian이나 Ubuntu에서는 `build-essential`, `pkg-config`, `libssl-dev`를 설치하세요.

```sh
cargo build --release -p mqx-server
cat > mqx.json <<'EOF'
{
  "listeners": [
    {"port": 1883, "host": "127.0.0.1", "listener_allow_anonymous": true}
  ]
}
EOF
target/release/mqextended -c mqx.json
```

다른 터미널에서 Mosquitto 클라이언트로 구독하고 발행해 보세요.

```sh
mosquitto_sub -t hello &
mosquitto_pub -t hello -m world
```

이 설정은 내 컴퓨터에서 오는 접속만 받고 비밀번호를 묻지 않습니다. 실제 서비스에는 쓰지 마세요.

## 다음 단계

| 하고 싶은 일 | 읽을 문서 |
| --- | --- |
| 서버에 설치하기 | [Linux에 설치](docs/ko/install/linux.md) |
| Kubernetes에서 클러스터 실행하기 | [Kubernetes에 설치](docs/ko/install/kubernetes.md) |
| 쓰던 Mosquitto를 바꾸기 | [Mosquitto에서 마이그레이션](docs/ko/install/migrate-from-mosquitto.md) |
| 설정 항목 찾기 | [MQExtended 브로커 설정](docs/ko/operate/configuration.md) |
| 새 버전으로 올리기 | [업그레이드](docs/ko/operate/upgrades.md) |
| 서비스 전에 성능 확인하기 | [성능](docs/ko/operate/performance.md) |
| 전체 문서 보기 | [MQExtended 문서](docs/ko/README.md) |

## 개발

```sh
cargo test --workspace
```

실제 Mosquitto와 비교하는 테스트는 따로 준비가 필요해서 기본으로는 건너뜁니다. [테스트](docs/ko/contributing/testing.md#차등-테스트)를 참고하세요.
