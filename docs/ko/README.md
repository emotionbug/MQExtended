# MQExtended 문서

[English](../README.md)

처음이라면 [개요](overview.md)를 읽고 [Linux](install/linux.md)나 [Kubernetes](install/kubernetes.md)에 설치해 보세요. 지금 Mosquitto를 쓰고 있다면 [Mosquitto에서 마이그레이션](install/migrate-from-mosquitto.md)부터 보세요.

## 설치

- [Linux에 설치](install/linux.md) — 서버 한 대에 브로커 하나를 systemd 서비스로 설치합니다.
- [Kubernetes에 설치](install/kubernetes.md) — Helm 차트로 Amazon EKS에 클러스터를 설치합니다.
- [Mosquitto에서 마이그레이션](install/migrate-from-mosquitto.md) — 쓰던 Mosquitto를 데이터를 유지한 채 바꿉니다.

## 운영

- [MQExtended 브로커 설정](operate/configuration.md) — JSON 파일의 모든 설정 항목.
- [클러스터](operate/cluster.md) — 브로커 여러 대를 함께 실행하는 방법과, 한 대가 멈췄을 때 일어나는 일.
- [업그레이드](operate/upgrades.md) — 새 버전으로 올리거나 되돌리는 방법.
- [백업과 복원](operate/backup-and-restore.md) — 무엇을 복사해 두고 어떻게 되살리는지.
- [AWS KMS 스토리지 암호화](operate/storage-encryption.md) — 저장하는 데이터를 AWS KMS 키로 암호화합니다.
- [모니터링](operate/monitoring.md) — `$SYS` 토픽, HTTP API, Prometheus 메트릭.
- [성능](operate/performance.md) — 부하 테스트 도구와 서비스 전에 확인할 것.

## 보안

- [인증 플러그인](security/auth-plugins.md) — 데이터베이스, HTTP 서비스, JWT 등으로 로그인과 권한을 확인합니다.
- [Dynamic Security](security/dynamic-security.md) — 브로커를 실행한 채로 사용자와 권한을 바꿉니다.
- [KMS 서명 CONNECT](security/kms-signed-connect.md) — AWS KMS 키로 서명한 토큰으로 로그인합니다.

## AWS IoT 호환

- [AWS IoT 호환](aws-iot/README.md) — AWS IoT SDK와 기기에 AWS IoT API 일부를 제공합니다. 이 주제의 문서 16개는 여기서 시작합니다.

## 참조

- [Mosquitto 호환성](reference/mosquitto-compatibility.md) — Mosquitto와 같은 점, 다른 점, 지원하지 않는 것.
- [용어집](reference/glossary.md) — 문서에서 쓰는 용어.

## 내부 구조

- [아키텍처](internals/architecture.md) — 코드 구성과 요청 처리 과정.
- [데이터 모델](internals/data-model.md) — 저장하는 데이터와 브로커끼리 복제하는 데이터.

## 기여

- [개발](contributing/development.md) — 개발 도구와 Mosquitto 기준 빌드 준비.
- [테스트](contributing/testing.md) — MQExtended를 Mosquitto와 비교하는 테스트 방법.
- [코딩 표준](contributing/coding-standards.md) — Rust 코드 규칙.
