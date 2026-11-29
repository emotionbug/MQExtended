# 성능

`mqx-bench`로 지연 시간과 처리량을 측정하고 검증 대상 배포 환경에서 영속 세션 트래픽을 검증하세요. 워크로드가 어떤 브로커 경로를 거치는지는 [요청 흐름](../internals/architecture.md#요청-흐름)을 참조하세요.

## 측정

`mqx-bench`는 MQTT 부하를 생성하며 브로커를 직접 시작할 수도 있습니다. 따라서 Mosquitto, 단독 MQExtended, 3노드 클러스터에 같은 워크로드를 실행할 수 있습니다.

```sh
cargo build --release -p mqx-server -p mqx-bench
export MOSQUITTO_BUILD_DIR=$HOME/mqx-reference/mosquitto/build
target/release/mqx-bench compare \
    --seconds 30 --rate 100 --json results.json
# persistent sessions, one-to-one:
target/release/mqx-bench compare --pattern one-to-one --publishers 200 --subscribers 200 \
    --qos 1 --persistent --rate 1000 --seconds 30 --drain-seconds 10 \
    --require-p99-below-ms 50 --json persistent.json
```

비교는 관리자 권한이 없는 사용자로 실행하세요. MQTT 클라이언트는 루프백 TCP를 사용하고 3개의 클러스터 피어는 새 자격 증명으로 상호 TLS(mTLS)를 사용합니다. `--state-dir`은 각 프로세스용 새 디렉터리를 만들 상위 디렉터리를 지정합니다. 별도의 로컬 장치를 사용하려면 `--voter-state-dirs /disk1/bench /disk2/bench /disk3/bench`도 전달하세요. 상위 디렉터리 3개는 미리 존재해야 하며 쓰기가 가능해야 합니다. 각 voter(투표 멤버)는 자신의 전용 실행 디렉터리에 WAL과 스냅샷을 보관합니다. 보고서에는 상위 디렉터리 3개가 기록되지만, 물리적으로 서로 독립적인지는 기록되지 않습니다. 별도의 호스트를 사용하려면 대신 각 호스트의 엔드포인트를 대상으로 `load`를 실행하세요.

`compare --persistent`는 Mosquitto와 단독 MQExtended 모두에서 기본 자동 저장 설정으로 디스크 영속성을 활성화합니다. clean session을 사용하는 단독 브로커의 결과 행은 메모리만 사용한 경우입니다. 보고서의 `storage` 필드는 `memory`, `autosave`, `raft-quorum`을 구분합니다.

CI 릴리스를 테스트하려면 `mqextended-linux-<full commit SHA>`와 `mqx-bench-linux-<full commit SHA>` 아티팩트를 사용하세요. 두 아티팩트는 `linux-bundle` 작업에서 생성됩니다. 각 번들을 풀고 해당 디렉터리에서 `sha256sum --check --strict SHA256SUMS`로 검증한 뒤 각각 `bin/mqextended`와 `mqx-bench`의 실행 권한을 복원하세요. `MQEXTENDED_RELEASE_BIN`을 브로커 바이너리의 절대 경로로 설정하세요. 실행 결과를 비교할 수 있도록 부하 생성기, 작업자 수, 스토리지, Mosquitto 바이너리는 동일하게 유지하세요.

각 페이로드에 송신 타임스탬프가 들어 있으므로 지연 시간은 발행자에서 구독자까지의 종단 간 시간입니다. 부하를 멈춘 뒤 남은 전달을 기다리는 시간이 끝났는데도 도착하지 않은 예상 전달 건을 손실로 셉니다. 중복은 별도로 집계합니다.

릴리스를 검증하려면 `--require-p99-below-ms`를 목표 `--rate`와 함께 사용하세요. `load`는 지정된 엔드포인트를 검사하고 `compare`는 결과의 모든 행을 검사합니다. 두 명령 모두 다음 중 하나에 해당하면 보고서를 쓴 뒤 실패를 반환합니다. p99가 한계에 도달했거나, 예정된 발행의 99% 미만만 송신했거나, 중복이나 손실이 있었거나, 남은 전달을 기다리는 시간이 끝난 뒤에도 QoS 핸드셰이크가 완료되지 않은 경우입니다. 메시지가 전달됐다고 해서 발행자가 확인 응답을 받았다는 뜻은 아닙니다.

## 워크로드 선택

- 예상 클라이언트 수, 페이로드 크기, QoS, 부하로 가하는 발행 속도, 팬아웃을 실제 조건에 맞추세요. `one-to-one`은 서로 독립적인 쌍을 테스트합니다. 팬아웃에서는 발행 한 건이 여러 전달로 이어질 수 있습니다. 처리량을 계산할 때는 부하 구간에 완료된 중복 없는 전달만 세고, 수락된 발행이나 잔여 처리 구간에 완료된 전달은 세지 마세요. 필요한 부하 수준과 포화 상태(`--rate` 생략)에서 모두 테스트하세요.
- retained가 아닌 QoS 0/1 트래픽에서 모든 수신자가 clean session을 사용하고 공유 구독 그룹의 순번 변경이 없다면 클러스터 메시의 빠른 경로를 사용할 수 있습니다. 이 경로로는 내구성 있는 전달을 측정할 수 없습니다. 영속 인박스의 전달은 송신 전에 Raft 쿼럼에 커밋됩니다. 단독 브로커의 자동 저장은 PUBACK을 보내기 전에 각 발행을 동기화하지 않습니다. 브로커가 비정상 종료되면 마지막 저장 이후의 상태를 잃을 수 있습니다. 단독 브로커의 재접속 동작을 내구성 벤치마크로 사용하지 마세요.
- 오프라인 동안 쌓인 메시지의 전달은 실시간 전달과 별도로 검증하세요. 구독자가 오프라인인 동안 번호를 매긴 메시지를 큐에 쌓고 다른 voter에서 세션을 재개한 뒤 session present, 전달 순서, 마지막 확인 응답까지 완료됐는지 확인하세요. 실제 클라이언트의 확인 응답 주기를 사용하세요. `set_tcp_nodelay true`(Helm에서는 `setTcpNoDelay=true`)를 테스트한다면 그 주기에서 잔여 처리 지연 시간과 패킷 오버헤드를 확인하세요.
- 오프라인 적체, 전송 중(in-flight) 전달, retained 데이터의 예상 최대치를 반영하세요. 유휴 상태뿐 아니라 부하가 몰리는 동안과 적체를 해소하는 동안에도 메모리를 측정하세요. 디스크 용량을 산정할 때는 [스토리지와 상태 증가](cluster.md#스토리지와-상태-증가)에 설명된 대로 WAL, 현재 스냅샷, 준비 중인 스냅샷, 예비 공간을 고려하세요.

## 배포 검증

각 voter의 데이터 디렉터리는 전원이 끊겨도 동기화한 데이터를 보존하는 독립 스토리지 장치에 두세요. WAL 동기화와 피어 네트워크 지연은 쿼럼 커밋 지연 시간에 영향을 줍니다. 파일 시스템을 공유하면 경합이 생길 수 있고, tmpfs는 시스템 장애 후 데이터 보존을 보장하지 않습니다. 둘 중 어느 쪽도 프로덕션 클러스터 검증에는 적합하지 않으며, 지연 시간 기준을 통과했다고 해서 전원 장애를 테스트한 것은 아닙니다.

수동으로 실행하는 [영속 세션 지연 시간 워크플로](../../../.github/workflows/persistent-latency.yml)는 GitHub 호스팅 러너에서 CI 릴리스를 초당 100건과 1,000건 발행으로 실행하며, 각 러너에서 voter 3개가 파일 시스템 하나를 공유합니다. JSON 보고서와 함께 `environment.txt`를 확인하세요. 기준을 통과해도 그 결과는 해당 워크로드와 파일 시스템에만 적용되며, 서로 독립된 프로덕션 voter에는 적용되지 않습니다.

별도로 프로비저닝한 스테이징 voter를 대상으로 `load`를 사용하세요. 스토리지와 피어 네트워크를 프로덕션과 동일하게 맞추고 SLO를 반영한 발행 속도와 p99 한계를 사용하세요. 예를 들어 보호된 로컬 터널 3개를 통해 초당 100건과 1,000건 발행을 p99 목표 50 ms로 테스트하려면 다음과 같이 실행하세요.

```sh
for rate in 100 1000; do
    target/release/mqx-bench load \
        --endpoint 127.0.0.1:11883 --endpoint 127.0.0.1:21883 --endpoint 127.0.0.1:31883 \
        --pattern one-to-one --publishers 200 --subscribers 200 --qos 1 --persistent \
        --seconds 30 --drain-seconds 10 --rate "$rate" --require-p99-below-ms 50 \
        > "persistent-$rate.json" || exit 1
done
```

클라이언트 엔드포인트는 자격 증명 없이 평문 MQTT로 통신합니다. 프로덕션 네트워크의 익명 리스너 대신 격리된 테스트 리스너나 보호된 스테이징 터널을 사용하세요. 터널과 클라이언트 호스트도 종단 간 지연 시간에 영향을 줍니다. 부하 테스트는 영속 세션을 생성하므로 폐기할 수 있는 스테이징 상태를 사용하세요.
