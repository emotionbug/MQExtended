# MQExtended

MQExtended는 Rust로 만든 MQTT 브로커입니다. MQTT 3.1, 3.1.1, 5 클라이언트에서 [Mosquitto 2.1.4와 같은 동작](docs/ko/reference/mosquitto-compatibility.md)을 목표로 합니다. 설정은 JSON으로 작성하며 Mosquitto 비밀번호 파일과 ACL 파일을 그대로 읽습니다.

[한국어 문서](docs/ko/README.md) · [English](README.md)

기본 구성은 **브로커 여러 대가 쓰기 가능한 SQL 데이터베이스 하나를 공유하는 방식**입니다. 한 대부터 시작해 같은 주소 뒤에 브로커를 추가할 수 있습니다. 한 대가 중단되면 클라이언트는 다른 브로커에 다시 연결해 영속 세션을 이어갑니다. PostgreSQL, MySQL, MariaDB, Oracle을 지원합니다. SQL 없이 한 대만 실행하려면 `standalone`을 `true`로 설정하세요.

## DB 없이 실행해 보기

일반 사용자로 실행합니다. [Linux 배포 파일](docs/ko/install/linux.md)이 있으면 빌드 대신 그 안의 `bin/mqextended`를 사용하세요. 직접 빌드하려면 [도구를 설치](docs/ko/contributing/development.md#빌드-도구)하고 저장소 루트에서 실행합니다.

```sh
cargo build --locked -p mqx-server
printf '%s\n' '{"standalone":true}' > mqx.json
target/debug/mqextended --test-config -c mqx.json
target/debug/mqextended -c mqx.json
```

리스너를 지정하지 않으면 로컬에서만 익명 MQTT(1883)와 HTTP API(9883)가 열립니다. 이 예제는 데이터를 메모리에만 저장합니다.

다른 터미널에서 `curl`과 `mosquitto-clients`로 확인합니다. Retained 메시지로 발행하면 발행이 끝난 뒤에 구독해도 받을 수 있습니다.

```sh
curl -fsS http://127.0.0.1:9883/api/v1/mqx/ready
mosquitto_pub -h 127.0.0.1 -t demo/hello -q 1 -r -m world
mosquitto_sub -h 127.0.0.1 -t demo/hello -C 1 -W 5
```

`ready`, `world`가 차례대로 나오면 성공입니다. Ctrl+C로 브로커를 종료하면 메시지도 사라집니다.

## 배포하기

| 작업 | 안내 |
| --- | --- |
| SQL과 로컬 저장소 중 선택 | [운영 방식](docs/ko/overview.md) |
| 서버나 구형 Linux 장비에 설치 | [Linux와 systemd](docs/ko/install/linux.md) |
| Kubernetes 또는 EKS에 설치 | [Helm](docs/ko/install/kubernetes.md) |
| DB 연결 및 RDS IAM 인증 | [DB 설정](docs/ko/operate/cluster.md) |
| DBA에게 설치 SQL과 권한 전달 | [스키마와 테이블](docs/ko/reference/database.md) |
| 기존 Mosquitto 클라이언트와 데이터 유지 | [이전 절차](docs/ko/install/migrate-from-mosquitto.md) |

설정, 모니터링, 업그레이드, AWS IoT와 개발 방법은 [문서 목차](docs/ko/README.md)에서 확인하세요.

## 라이선스

MQExtended 자체 코드는 [MIT 라이선스](LICENSE)입니다. 상업적으로 사용할 수 있습니다. 재배포할 때는 라이선스와 [외부 구성 요소 고지](THIRD-PARTY-NOTICES)를 포함하세요.
