# 브로커 업그레이드와 롤백

두 빌드가 같은 DB와 상태 형식을 사용할 수 있을 때만 한 대씩 교체할 수 있습니다. 중단한 브로커의 클라이언트는 재접속해야 합니다. 한 대뿐이면 서비스가 잠시 중단됩니다.

## 업그레이드 전

1. `mqextended --version`, 정확한 빌드나 이미지 태그, 설정과 현재 설치 경로를 기록하고 기존 배포 파일을 보관합니다. `$SYS/broker/version`은 Mosquitto 호환 버전입니다.
2. [상태와 스키마 호환성](#상태-버전)을 확인합니다. 모르면 운영 DB가 아니라 격리한 복원본에서 시험하세요.
3. [일관된 백업](backup-and-restore.md)을 만듭니다. 단독 모드는 중지하고 마지막 저장 파일을 복사합니다.
4. 새 바이너리로 `--test-config -c FILE`을 실행합니다. 교체 중에는 ID, 공유 제한, 인증과 리스너 정책을 유지하세요.

### SQL 사용 시

[스키마 이력](../reference/database.md#mqtt-데이터-조회)을 확인하고 **새 빌드**에 포함된 SQL을 사용합니다.

- 수동 모드에서는 DBA가 누락된 번호의 SQL만 순서대로 적용하고 새 테이블 권한을 줍니다. 브로커 계정으로 새 바이너리의 `--check-schema -c FILE`을 실행합니다.
- 자동 모드는 기동 시 누락된 SQL을 적용합니다. `--check-schema`는 설치하지 않습니다. 변경이 기존 브로커와 호환되지 않으면 새 바이너리를 시작하기 **전에** 전부 중지하세요.

버전 행을 편집하지 마세요. 스키마가 정상이더라도 상태나 공유 설정은 호환되지 않을 수 있습니다.

## 순차 교체

호환되는 빌드라면 준비된 다른 브로커를 최소 한 대 남겨 둡니다. Linux에서는 한 대를 트래픽에서 빼고 [바이너리를 교체](#linux-바이너리-교체)한 후 복귀시킵니다. [Kubernetes](../install/kubernetes.md#재시작과-업그레이드)는 이미지 태그를 바꾸고 StatefulSet 교체를 확인하세요.

매번 로그, [준비 상태](monitoring.md), 새 브로커에서 발행한 메시지를 다른 브로커에서 받는지 확인합니다. 실패하면 교체를 멈추세요. 비정상 종료된 브로커의 ID는 [임대 만료](cluster.md#장애와-복구) 후에 재사용합니다.

호환되지 않으면 점검 시간을 확보하고 모든 쓰기를 중단한 뒤 새 빌드의 이전 절차를 따릅니다. 순차 재시작으로 형식이 바뀌지는 않습니다.

## Linux 바이너리 교체

[제공한 서비스](../install/linux.md#linux-서비스-설치)는 [새 파일을 검증](../install/linux.md#배포-파일-검증)하고 `bundle`에 절대 경로, `release`에 새 디렉터리 이름을 지정합니다. 기존 버전 옆에 설치하세요.

```sh
(
    set -eu
    cd "${bundle:?set bundle}"
    sha256sum --check --strict SHA256SUMS
    dest="/opt/mqextended/releases/${release:?set release}"
    sudo mkdir -m 0755 "$dest"
    sudo install -D -m 0755 bin/mqextended "$dest/bin/mqextended"
    sudo install -m 0644 LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html "$dest/"
    sudo "$dest/bin/mqextended" --test-config -c /etc/mqextended/mqextended.json
)
readlink /opt/mqextended/current
```

`readlink` 결과를 기록하고 트래픽을 뺀 뒤 `sudo systemctl stop mqextended.service`를 실행합니다. 종료 오류가 있는지 로그를 확인하고 단독 모드는 이때 [백업](backup-and-restore.md#단독-브로커)합니다. 특별한 요구가 없으면 유닛과 설정은 그대로 둡니다.

```sh
sudo ln -s "releases/${release:?set release}" /opt/mqextended/.current-next &&
sudo mv -T /opt/mqextended/.current-next /opt/mqextended/current
```

링크 전환에 성공하면 `sudo systemctl start mqextended.service`를 실행하고 `systemctl status mqextended.service`로 확인합니다. 유닛이나 추가 설정을 바꿨다면 기동 전에 `sudo systemctl daemon-reload`를 실행합니다.

## 롤백

- **저장소가 호환되면** 해당 브로커를 격리해 중지하고 위와 같은 방법으로 `current`를 기록해 둔 버전으로 돌리거나 이전 Helm 값과 이미지를 복원합니다. 변경한 설정도 되돌리고 서비스를 확인합니다.
- **호환되지 않으면** 모든 쓰기를 중단합니다. 조사용 복사본을 남기고 [이전 백업 전체](backup-and-restore.md)와 해당 빌드를 복원합니다. 백업 이후 변경분은 사라집니다. 바이너리나 Helm만 되돌려도 데이터는 복원되지 않습니다.

## 상태 버전

현재 브로커 상태 버전은 **1**입니다. SQL 버전은 테이블 구조를, 상태 버전은 데이터와 저널 항목의 해석 방식을 나타냅니다. 시작할 때 [공유 설정](configuration.md#공유-설정)도 비교합니다.

첫 릴리즈 이전 개발 빌드는 버전 번호를 유지한 채 초기 SQL과 저장 형식을 바꿨습니다. 버전 번호가 같아도 호환이 보장되지 않습니다. 백업과 정확한 빌드를 함께 보관하고, 폐기 가능한 이전 테스트 DB는 이력을 수정하지 말고 새 DB에서 시작하세요.
