# MQExtended 문서

처음이라면 [DB 없이 실행해 보기](../../README.ko.md#db-없이-실행해-보기)부터 시작하세요. 한국어 문서는 릴리즈 시점에 [영어 원문](../README.md)과 맞춥니다.

## 설치

| 목적 | 먼저 볼 문서 | 다음 단계 |
| --- | --- | --- |
| SQL 없이 한 대만 실행 | [저장 방식 선택](overview.md) | [로컬 저장과 복원](operate/backup-and-restore.md#단독-브로커) |
| Linux 서버에 설치 | [배포 파일과 systemd](install/linux.md) | [DB 연결](operate/cluster.md) |
| Kubernetes에 설치 | [Helm 차트](install/kubernetes.md) | [EKS에서 RDS 인증](install/kubernetes.md#aws-db-인증) |
| Mosquitto 교체 | [기본값 차이](reference/mosquitto-compatibility.md#기본값) | [설정 변환과 데이터 이전](install/migrate-from-mosquitto.md) |

## 설정

- [브로커 JSON](operate/configuration.md): 리스너, TLS, 사용량 제한, 로그, 브리지, 재시작이 필요한 변경 사항
- [공유 DB](operate/cluster.md): 연결 파일, 비밀번호와 AWS 인증, 브로커 추가, 장애 대응
- [DBA용 SQL](reference/database.md): 엔진별 DDL, 권한, 스키마 확인, 조회 예제
- [클라이언트 접근 제어](operate/configuration.md#클라이언트-접근-제어): 비밀번호와 ACL 파일, [Dynamic Security](security/dynamic-security.md), [외부 인증 플러그인](security/auth-plugins.md), [KMS 서명 CONNECT](security/kms-signed-connect.md)
- [AWS IoT 인터페이스](aws-iot/README.md): 엔드포인트, 기기 등록, 정책, 규칙, 이벤트. RDS에 연결할 때는 필요하지 않습니다.

## 운영

| 작업 | 안내 |
| --- | --- |
| 준비 상태 확인, 지연 원인 조사, 지표 수집 | [모니터링](operate/monitoring.md) |
| 처리량과 전달 지연, 누락된 응답 측정 | [성능 측정](operate/performance.md) |
| 데이터 보관과 복구 | [백업과 복원](operate/backup-and-restore.md) · [로컬 파일 KMS 암호화](operate/storage-encryption.md) |
| 바이너리나 이미지 교체 및 롤백 | [업그레이드](operate/upgrades.md) |

## 구조와 개발

- [Mosquitto 호환성](reference/mosquitto-compatibility.md) · [용어](reference/glossary.md)
- [브로커 구조](internals/architecture.md) · [MQTT 상태 저장과 복구](internals/data-model.md)
- [개발 환경](contributing/development.md) · [테스트](contributing/testing.md) · [코딩 규칙](contributing/coding-standards.md)
