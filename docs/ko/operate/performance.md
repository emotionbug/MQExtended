# MQTT 성능 측정

`mqx-bench`로 구독자의 메시지 수신과 발행자의 응답 완료 여부를 확인하세요. 먼저 필요한 발행 속도에서 지연을 측정하고, 처리량의 상한이 궁금하면 속도 제한을 푼 상태로 별도 측정합니다.

## 실행 중인 환경 측정

`cargo build --locked --release -p mqx-bench`로 빌드합니다. 인증 없는 평문 MQTT 3.1.1을 사용하므로 외부에 익명 리스너를 열지 말고 격리된 환경이나 보호된 터널을 사용하세요. 영속 테스트는 세션을 남기므로 일회용 저장소에서 실행합니다.

다음 예는 발행·구독 200쌍을 세 주소에 분산합니다. `--rate`는 클라이언트별이 아닌 **전체 초당 발행 수**입니다. 한 대라면 `--endpoint`를 하나만 지정합니다.

```sh
target/release/mqx-bench load \
    --endpoint 127.0.0.1:11883 --endpoint 127.0.0.1:21883 --endpoint 127.0.0.1:31883 \
    --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --payload-bytes 256 --inflight 20 \
    --rate 1000 --seconds 30 --drain-seconds 10 \
    --require-p99-below-ms 50 > persistent.json
```

주소와 지연 목표를 조절하세요. 포화 상태를 측정하려면 `--rate`와 `--require-p99-below-ms`를 모두 제거합니다. 임시 세션은 `--persistent`를 뺍니다. 한 명이 여러 명에게 보내면 `fan-out`, 여러 명이 한 명에게 보내면 `fan-in`, 그룹 내에서 한 번만 전달하려면 `shared`를 씁니다.

## 결과 읽기

| 필드 | 의미 |
| --- | --- |
| `published`, `published_per_second` | 실제 발행량과 속도. 목표 속도와 비교 |
| `acknowledged` | 완료된 QoS 1·2 교환 수. 발행 응답보다 구독 수신이 빠를 수도 있음 |
| `delivered_per_second` | 부하 구간 내 중복 제외 전달 속도. 추가 수신 대기 시간은 제외 |
| `expected_deliveries`, `unique_deliveries`, `late_deliveries` | 기대 건수, 추가 대기를 포함한 수신 건수, 추가 대기 중 수신한 건수 |
| `lost`, `duplicates` | 추가 대기 후에도 못 받은 건수와 중복 건수. 시간 초과만으로 영구 유실을 단정할 수 없음 |
| `delivery_latency.p99_ns` | 본문에 담은 송신 시각을 기준으로 측정한 99백분위 지연. 나노초이므로 1,000,000으로 나누면 밀리초 |

`--require-p99-below-ms`는 `--rate`가 필요합니다. p99가 없거나 한도 이상, 예정 발행량의 99% 미만, 전달 누락이나 중복, 미완료 응답 중 하나라도 있으면 보고서를 기록한 뒤 실패합니다. `compare`는 각 행에 적용합니다.

## 로컬 빌드 비교

[Mosquitto와 PostgreSQL 도구](../contributing/development.md)를 설치하고 일반 사용자로 실행합니다. `compare`는 Mosquitto, 단독 MQExtended, 일회용 PostgreSQL을 공유하는 브로커 세 대를 시작합니다.

```sh
cargo build --locked --release -p mqx-server -p mqx-bench
export MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build
target/release/mqx-bench compare --seconds 30 --rate 100 --json results.json
```

`--pattern`을 생략하면 fan-in, fan-out, one-to-one을 QoS 0과 1에서 비교합니다. 동일한 설정을 받는 이전 바이너리와 비교하려면 다음처럼 실행합니다.

```sh
target/release/mqx-bench compare --baseline-bin /path/to/previous/mqextended \
    --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --rate 1000 --seconds 30 --drain-seconds 10 \
    --json comparison.json
```

각 빌드는 빈 상태에서 시작하며 `storage` 값은 `memory`, `autosave`, `shared-postgresql`입니다. `--persistent`일 때 Mosquitto와 단독 모드는 자동 저장을 사용합니다. 짧은 측정은 저장 전에 끝날 수 있습니다. 이 비교는 업그레이드나 관리형 DB의 네트워크·커밋 지연을 재현하지 않습니다.

[CI](../../../.github/workflows/ci.yml)의 `linux-bundle` 결과물 `mqextended-linux-<전체 커밋 SHA>`와 `mqx-bench-linux-<전체 커밋 SHA>`를 쓴다면 각 디렉터리에서 `sha256sum --check --strict SHA256SUMS`를 실행하세요. 두 바이너리에 실행 권한을 주고 `MQEXTENDED_RELEASE_BIN`에 브로커의 절대 경로를 설정합니다. [반복 측정 예제](../../../.github/workflows/persistent-latency.yml)도 참고하세요.

## 병목 찾기

- 발생기, 본문 크기, 클라이언트·워커 수, DB, 저장 방식, 추가 대기 시간을 고정하고 같은 부하와 포화 상태를 각각 여러 번 측정합니다. 처리량과 상위 지연을 함께 기록하세요. CPU만 측정한 결과로 DB 쓰기 성능을 판단하지 마세요.
- [대기와 처리 시간](monitoring.md#prometheus-지표)을 DB 커밋, 잠금, 디스크 사용량과 비교하세요. PostgreSQL 저널 연결은 쿼리 계획을 재사용하고 지원되면 큰 레코드에 LZ4를 씁니다. 명시한 `plan_cache_mode`와 `default_toast_compression`이 우선합니다.
- Linux의 `compare`는 브로커 프로세스만 합산합니다. DB 자원은 별도로 측정합니다. 연결당 메모리에는 구독이 포함됩니다. CPU와 `write_bytes`에는 추가 대기 시간이 포함되며 쓰기 바이트는 동기화 횟수가 아닙니다. 얻지 못한 지표는 `null`입니다.
- SQL 모드에서는 라우팅 인덱스, 활성 세션, 아직 반영되지 않은 데이터와 [필요 시 조회](../internals/data-model.md#복구)가 몰릴 때를 감안하세요. 재접속과 많은 Retained 토픽에 일치하는 구독을 시험합니다. 단독 모드는 전체 상태를 메모리에 둡니다. 같은 부하를 반복한 후 `/proc/<pid>/status`의 `VmRSS`와 `/proc/<pid>/fd`를 비교하세요.

## 재접속과 대기 메시지

고정된 클라이언트 ID로 반복 접속할 때는 `storm`을 사용합니다.

```sh
target/release/mqx-bench storm --endpoint 127.0.0.1:1883 \
    --clients 2000 --persistent --rate 8000 --seconds 60
```

영속 구독자를 끊고 일련번호를 붙여 발행한 뒤 다른 브로커에서 재개하세요. Session Present, 순서, 마지막 응답을 확인합니다. 실제 클라이언트의 응답 속도에 맞추고 `set_tcp_nodelay`(Helm의 `setTcpNoDelay`)를 켰다면 같은 부하에서 큐를 비우는 시간과 패킷 비용을 비교하세요.
