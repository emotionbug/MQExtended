# Kubernetes에 설치하기

[Helm 차트](../../../deploy/helm/mqextended/)는 하나의 Service 뒤에 StatefulSet을 배포합니다. 기본은 브로커 두 대와 MQTT over TLS입니다. **외부 SQL DB**를 사용하므로 DB나 브로커용 PVC는 만들지 않습니다. EKS가 아니어도 됩니다.

## DB와 이미지 준비

- 배포 환경마다 [쓰기 가능한 DB](../operate/cluster.md)를 따로 준비하세요. 다른 릴리즈가 같은 DB를 쓰면 안 됩니다. `mqtt-0`은 노드 ID 1, `mqtt-1`은 2를 받습니다.
- 차트와 같은 소스에서 [이미지](../../../Dockerfile)를 빌드하고 클러스터에서 접근 가능한 레지스트리에 변경되지 않는 태그로 올립니다. Oracle은 Oracle Client 라이브러리도 추가합니다.
- Helm과 `kubectl`의 클러스터와 네임스페이스를 맞추고 저장소 루트에서 실행하세요. 예시의 릴리즈 이름은 `mqtt`입니다.

## Secret 만들기

비밀번호나 개인 키는 Helm 값에 넣지 않습니다. 다음 파일을 준비합니다.

| Secret | 파일 |
| --- | --- |
| `broker-db` | [database.conf](../operate/cluster.md#연결-파일)와 DB CA인 `db-ca.pem` |
| `broker-auth` | Mosquitto 형식의 `password_file`과 `acl_file` |
| `broker-tls` | 클라이언트가 사용할 DNS 이름(필요하면 `mqtt` 포함)으로 발급한 `server.crt`와 `server.key` |

```sh
kubectl create secret generic broker-db --from-file=database.conf --from-file=ca.crt=db-ca.pem
kubectl create secret generic broker-auth --from-file=password_file --from-file=acl_file
kubectl create secret tls broker-tls --cert=server.crt --key=server.key
```

이미 DB CA를 신뢰한다면 `--from-file=ca.crt=db-ca.pem`을 빼고 `database.useCA: false`로 설정합니다.

## Helm 값 설정

다음을 `values.yaml`로 저장하고 이미지 이름과 태그를 교체하세요. 차트가 연결 파일 경로와 각 노드 ID를 포함한 JSON을 만듭니다.

```yaml
image:
  repository: registry.example.org/mqextended
  tag: "build-42"
database:
  engine: postgresql
  schemaMode: auto
  existingSecret: broker-db
  useCA: true
auth:
  existingSecret: broker-auth
mqttTLS:
  existingSecret: broker-tls
```

- DBA가 관리하면 Pod 시작 전에 [SQL 적용과 권한 부여](../reference/database.md#ddl-직접-적용)를 마치고 `database.schemaMode: manual`로 바꿉니다. DBA 자격 증명은 마운트하지 마세요.
- `auth`는 MQTT 클라이언트 인증, `database.auth`는 브로커의 DB 인증입니다.
- 기본 Service는 `ClusterIP`입니다. 외부 주소는 `service.type: LoadBalancer`를 사용하세요. `listeners.mqtt`, `listeners.ws`, `listeners.wss`도 선택할 수 있습니다. 평문 리스너로 민감한 데이터를 보내지 마세요.
- TCP_NODELAY는 `setTcpNoDelay`, [브로커 제한](../operate/configuration.md#공유-설정)은 `brokerOptions`로 설정합니다. 숫자와 불리언에는 따옴표를 붙이지 않습니다. [기본값](../../../deploy/helm/mqextended/values.yaml)과 [허용 키](../../../deploy/helm/mqextended/values.schema.json)를 확인하세요.

## AWS DB 인증

EKS에서는 기존 ServiceAccount에 [DB 역할](../operate/cluster.md#aws)을 연결하고 `database.conf`에서 비밀번호를 뺍니다. RDS PostgreSQL, MySQL, MariaDB라면 설치 전에 예제 값에 다음을 병합합니다.

```yaml
serviceAccountName: mqtt
database:
  auth: iam
  region: us-east-1
```

RDS Oracle은 `database` 아래에 `engine: oracle`, `auth: secrets_manager`, `secretId`, `useCA: false`를 설정하세요. `broker-db`에 Oracle Net 설정과 지갑을 넣습니다. 차트는 `TNS_ADMIN`을 마운트 위치인 `/etc/mqextended/database`로 설정합니다.

## 설치와 확인

```sh
helm upgrade --install mqtt deploy/helm/mqextended -f values.yaml --wait
kubectl rollout status statefulset/mqtt
kubectl get pods,service -l app.kubernetes.io/instance=mqtt
kubectl logs mqtt-0 -c broker
```

기본 구성에서는 Pod 두 개가 Ready여야 합니다. 같은 네임스페이스에서 서버 CA, 비밀번호, 테스트 토픽 권한이 있는 클라이언트로 `mqtt:8883`에 접속해 메시지 발행과 수신을 확인합니다. 시작하지 못하면 로그와 [DB 오류 안내](../operate/cluster.md#장애와-복구)를 비교하세요.

9883은 루프백 [상태 확인](../operate/monitoring.md#http-api) 전용입니다. ACL은 `/api/v1/mqx/live`와 `/api/v1/mqx/ready`만 허용합니다. Service는 이 포트나 `/metrics`를 노출하지 않습니다.

## 재시작과 업그레이드

[호환성과 백업](../operate/upgrades.md#업그레이드-전)을 확인한 후 `values.yaml`의 `image.tag`를 바꾸고 설치와 상태 확인 명령을 다시 실행합니다. Kubernetes는 한 Pod가 준비되면 다음 Pod를 교체합니다. 한 대뿐이면 서비스가 잠시 중단됩니다. 비정상 종료 뒤에는 이전 임대가 만료될 때까지 기다려야 할 수 있습니다.

| 변경 | 작업 |
| --- | --- |
| 브로커 대수 | `replicaCount` 변경 후 Helm 재실행 |
| TLS 인증서, MQTT 비밀번호·ACL | Secret 갱신 후 Kubernetes가 파일을 반영하고 브로커가 [다시 읽을 때](../operate/configuration.md#다시-읽기와-재시작)까지 대기 |
| DB 연결 파일·CA | Secret 갱신 후 `kubectl rollout restart statefulset/mqtt` 실행, 교체 상태 확인 |
| 공유 제한 | [DB에 저장되는 설정](../operate/configuration.md#공유-설정) 확인. Pod 재시작만으로 변경되지 않음 |

Helm 릴리즈를 제거해도 외부 DB는 남습니다. Helm 롤백은 DB를 복구하지 않습니다.
