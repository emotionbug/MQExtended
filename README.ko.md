# MQExtended

클라이언트를 변경하지 않고 Mosquitto를 대체할 수 있는 Rust 기반 클러스터형 MQTT 브로커입니다.

[English](README.md)

- **Mosquitto 2.1.4 호환.** 차등 테스트로 실제 MQTT 3.1, 3.1.1, 5 클라이언트의 패킷 교환을 Mosquitto와 비교합니다. MQExtended는 Mosquitto의 비밀번호, ACL, Dynamic Security(동적 보안) 및 영속화 파일을 읽습니다. 브로커 자체는 [MQExtended 브로커 설정](docs/ko/operate/configuration.md)의 JSON 형식만 받으므로 마이그레이션 전에 `mosquitto.conf`를 변환하세요.
- **액티브-액티브 클러스터.** 부하를 분산하는 단일 주소를 통해 어떤 클라이언트든 어느 노드에나 연결할 수 있습니다. 세션, 구독, retained 메시지, 영속 큐를 Raft로 복제합니다. 노드 세 개 중 하나를 잃어도 복제된 상태는 손실되지 않으며, 손실된 노드의 Will 메시지는 한 번만 발행됩니다. 클러스터가 트래픽을 처리하는 중에도 노드를 추가, 제거, 교체할 수 있습니다. [자동 복구](docs/ko/operate/cluster.md#자동-복구)는 기본으로 활성화됩니다. 쿼럼을 잃은 뒤에도 남은 노드가 서비스를 계속할 수 있지만, 폐기된 분기에만 도달한 쓰기는 손실됩니다.
- **MQTT 브로커 기능.** TCP, TLS, WebSocket, Unix 소켓 및 PROXY 프로토콜 리스너, 브리지(클러스터에서 브리지당 소유자 한 노드), 영속화, `mosquitto_ctrl`을 사용하는 내장 Dynamic Security, 파일·데이터베이스·HTTP·JWT·LDAP·gRPC 백엔드를 제공하는 내장 mosquitto-auth-plug 및 mosquitto-go-auth([인증 플러그인](docs/ko/security/auth-plugins.md)), `$SYS` 토픽과 HTTP API, `mosquitto` 프로세스와 같은 systemd 준비 상태 알림, 권한 강등 및 시그널 처리를 지원합니다.
- **AWS 워크로드 로그인(선택 사용).** `mqext_kms.so`는 수명이 짧은 CONNECT 토큰을 고정된 공개 키로 검증합니다. KMS 키로 서명할 수 있는 주체는 IAM이 제어하고, MQTT 접근은 브로커의 `acl_file`이 제어합니다. 메시지마다 AWS를 호출하지 않습니다. [KMS 서명 CONNECT](docs/ko/security/kms-signed-connect.md)를 참고하세요.
- **AWS IoT API 및 디바이스 세션(선택 사용).** SigV4 REST 요청에는 [AWS IoT HTTPS 엔드포인트](docs/ko/aws-iot/endpoint.md)를 전용으로 사용하고, 등록된 MQTT 디바이스에는 별도의 리스너를 사용하세요. 레지스트리, 정책, 섀도, Jobs(작업), 규칙은 브로커의 로컬 상태를 사용합니다. 외부 서비스에는 명시적인 바인딩이 필요합니다. 일반 MQTT 리스너는 자체 인증을 유지합니다.
- **운영.** 노드 간 상호 TLS(mTLS), 클러스터 상태와 MQTT 준비 상태를 위한 별도 엔드포인트, Prometheus 메트릭, [콜드 복원 절차](docs/ko/operate/backup-and-restore.md#콜드-백업과-복원)를 제공합니다. 운영 환경으로 전환하기 전에 대상 스토리지에서 [영속 QoS 지연 시간을 검증](docs/ko/operate/performance.md#배포-검증)하세요.

## 빠른 시작

새 디렉터리에 Linux 번들을 빌드하세요. 서비스는 설치하거나 시작하지 않습니다. 예제 리스너는 `127.0.0.1:1883`에서만 수신하며, 로컬 프로세스는 모두 자격 증명 없이 연결할 수 있습니다.

```sh
work=$(mktemp -d)
bundle="$work/bundle"
./scripts/stage-linux.sh "$bundle"
(cd "$bundle" && sha256sum --check --strict SHA256SUMS)
"$bundle/bin/mqextended" --test-config -c "$bundle/etc/mqextended.json"
```

준비한 브로커를 현재 사용자 계정으로 빈 포트에서 실행하거나 단독 systemd 서비스를 설치하려면 [Linux에 설치](docs/ko/install/linux.md)를 따르세요. EKS에서 실행 중인 클러스터에는 [Kubernetes에 설치](docs/ko/install/kubernetes.md)를 따라 Helm으로 MQExtended를 설치하세요. 이미 브로커를 운영하고 있다면 [Mosquitto에서 마이그레이션](docs/ko/install/migrate-from-mosquitto.md) 또는 [업그레이드](docs/ko/operate/upgrades.md)를 따르세요.

## 문서

[MQExtended 문서](docs/ko/README.md)에서 설치 및 운영 가이드, 설정, 호환성 참조, 기여자 문서로 이동할 수 있습니다.

## 빌드와 테스트

```sh
cargo test --workspace
```

차등 테스트와 장애 조치 테스트에는 Mosquitto 기준 빌드가 필요하며, 기본적으로 `#[ignore]`로 제외됩니다. [차등 테스트](docs/ko/contributing/testing.md#차등-테스트)를 참고하세요. CI는 두 테스트를 모두 실행합니다.
