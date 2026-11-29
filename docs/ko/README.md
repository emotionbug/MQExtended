# MQExtended 문서

이 색인에서 MQExtended를 평가하거나 배포·운영하는 데 필요한 문서와 개발에 기여하는 방법을 찾아볼 수 있습니다.

[English](../README.md)

## 시작하기

- [개요](overview.md) — MQExtended 소개, 대상 사용자, 목표가 아닌 것, 마일스톤별 개발 방향.

## 설치

- [Linux에 설치](install/linux.md) — Linux 릴리스 번들을 빌드하고 확인한 다음 단독 systemd 서비스를 설치합니다.
- [Kubernetes에 설치](install/kubernetes.md) — 토폴로지를 선택하고 EKS에 Helm으로 설치한 다음 브로커 Pod를 재시작하거나 롤아웃합니다.
- [Mosquitto에서 마이그레이션](install/migrate-from-mosquitto.md) — 설정과 버전 차이를 확인하고, 브로커 로그에서 클라이언트 동작을 파악하고, 상태를 이전한 뒤 전환합니다.

## 운영

- [MQExtended 브로커 설정](operate/configuration.md) — JSON 설정과 예제.
- [클러스터](operate/cluster.md) — `cluster` 객체와 네트워크를 설정하고, 노드를 부트스트랩하고, 멤버십을 변경합니다. 노드 장애가 클라이언트에 어떤 영향을 주는지도 설명합니다.
- [업그레이드](operate/upgrades.md) — 상태 버전, 단독 브로커의 업그레이드와 롤백, 클러스터 롤링 업그레이드.
- [백업과 복원](operate/backup-and-restore.md) — 콜드 백업을 만들고, 클라이언트 트래픽을 보내기 전에 복원한 클러스터를 검증합니다.
- [AWS KMS 스토리지 암호화](operate/storage-encryption.md) — 고객 관리형 AWS KMS 키로 브로커 스토리지 암호화를 설정합니다.
- [모니터링](operate/monitoring.md) — `$SYS` 토픽, Mosquitto HTTP API, 클러스터 상태 엔드포인트, Prometheus 메트릭.
- [성능](operate/performance.md) — `mqx-bench`를 실행하고, 워크로드를 선택하고, 배포를 검증합니다.

## 보안

- [인증 플러그인](security/auth-plugins.md) — 내장 포팅 구현인 mosquitto-auth-plug와 mosquitto-go-auth를 활성화하고, 설정 조합, 클라이언트에서 확인할 수 있는 차이, 캐싱, 클러스터 동작을 확인합니다.
- [Dynamic Security](security/dynamic-security.md) — 내장 플러그인을 활성화하고 첫 시작에 필요한 절차를 따릅니다. 클러스터 복제와 Mosquitto와의 차이를 확인합니다.
- [KMS 서명 CONNECT](security/kms-signed-connect.md) — KMS로 서명한 MQTT CONNECT 토큰으로 AWS 워크로드를 인증합니다.

## AWS IoT 호환성

- [AWS IoT 호환](aws-iot/README.md) — AWS IoT 호환 인터페이스를 설정하고 사용하는 방법을 설명하는 16개 문서의 안내입니다.

## 참조

- [Mosquitto 호환성](reference/mosquitto-compatibility.md) — 동등성 보장 범위: 기준 구현 버전, 규칙 목록, 의도적 차이.
- [용어집](reference/glossary.md) — 문서에서 사용하는 용어.

## 내부 구조

- [아키텍처](internals/architecture.md) — 크레이트 계층, 요청 흐름, 클러스터 설계, Raft를 먼저 도입한 이유.
- [데이터 모델](internals/data-model.md) — 상태 계층, 복제 명령, 디스크 레이아웃.

## 기여

- [개발](contributing/development.md) — 툴체인, Mosquitto 2.1.4 기준 빌드, 명령.
- [테스트](contributing/testing.md) — 테스트 계층, 동등성 표, 실제 Mosquitto를 대상으로 하는 차등 테스트.
- [코딩 표준](contributing/coding-standards.md) — Rust 규칙, 동등성 주석, 오류, 모듈 구조.
