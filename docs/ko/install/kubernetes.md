# Kubernetes에 설치

[Helm 차트](../../../deploy/helm/mqextended)를 사용해 Amazon EKS에 새 MQExtended 클러스터를 설치하고 실행하세요. 차트는 노드 ID, 피어 IP, 피어 키를 요구하지 않고 클러스터를 시작합니다.

## 토폴로지

**처음 설치할 때** 토폴로지를 선택하세요.

| Helm 값 | MQTT를 처리하는 Pod 수 | 전체 voter(투표 멤버) 수 | voter 하나가 중지되면 |
| --- | ---: | ---: | --- |
| `replicaCount=1` | 1 | 1 | 해당 Pod가 자신의 PVC로 재시작할 때까지 서비스를 제공하지 않습니다. |
| `replicaCount=2` | 2 | 2 | 쿼럼 손실 제한 시간이 지나면 남은 Pod가 단독으로 서비스를 계속합니다([자동 복구](../operate/cluster.md#자동-복구)). `autoRecover.enabled=false`이면 쓰기에 필요한 쿼럼이 없으므로, 누락된 voter가 자신의 PVC로 재시작할 때까지 새 연결을 받지 않습니다. |
| `replicaCount=2,additionalVoter.enabled=true` | 2 | 3 | 남은 과반이 MQTT를 처리합니다. MQTT를 처리하던 Pod 하나에 장애가 나도 **MQTT Pod 하나와 추가 voter**가 쓰기를 계속 커밋할 수 있습니다. |
| 기본값(`replicaCount=3`) | 3 | 3 | 남은 두 노드가 서비스를 계속합니다. 어느 voter든 MQTT 트래픽을 받을 수 있습니다. |

모든 토폴로지에서 [자동 복구](../operate/cluster.md#자동-복구)가 활성화되어 있습니다. 손실된 쪽에만 도달한 쓰기를 포기하는 대신 쿼럼을 기다리려면 `autoRecover.enabled=false`로 설정하세요.

추가 voter는 가벼운 감시 노드가 아니라 전체 복제본을 유지합니다. 각 voter에 스케줄링 가능한 전용 워커와 볼륨을 할당하세요. 가용 영역 하나가 중단되어도 서비스를 유지해야 한다면 워커와 voter를 여러 가용 영역에 분산하세요. EBS 볼륨은 원래 영역에서만 다시 연결할 수 있으므로, 단일 노드 구성은 다른 영역으로 장애 조치할 수 없습니다.

## 설치

IPv4 EKS 클러스터에 Helm 3, [cert-manager](https://cert-manager.io/docs/installation/helm/), `WaitForFirstConsumer`를 사용하는 [EBS CSI StorageClass](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html)를 준비하세요. [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/create-storage-class.html)는 프로비저너로 `ebs.csi.eks.amazonaws.com`을 사용하고, 표준 EBS CSI 드라이버를 쓰는 클러스터는 `ebs.csi.aws.com`을 사용합니다. 프로비저너 이름이 아니라 실제 StorageClass 이름을 사용하세요. 워커가 이미지 레지스트리에 접근할 수 있게 하세요. 다음 절차는 `kubectl` 컨텍스트가 대상 클러스터를 가리킨다고 가정합니다.

1. 체크아웃한 소스에서 이미지를 빌드하고 기존 ECR 리포지토리에 푸시하세요. 워커 노드의 아키텍처를 선택하세요(Graviton은 `linux/arm64`). 빌드마다 새 태그를 사용하세요.

   ```sh
   region=us-east-1
   repo=$(aws ecr describe-repositories --region "$region" --repository-names mqextended \
     --query 'repositories[0].repositoryUri' --output text)
   tag=$(git rev-parse HEAD)
   aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "${repo%%/*}"
   docker buildx build --platform linux/amd64 -t "$repo:$tag" --push .
   ```

2. 디바이스가 이미 사용하는 클라이언트 리스너를 선택한 다음 해당 리스너의 Secret을 만드세요. 차트는 브로커 설정을 JSON으로 생성합니다. 활성화된 모든 클라이언트 리스너가 같은 비밀번호 파일과 ACL 파일을 사용합니다.

   | 값 | 리스너 |
   | --- | --- |
   | `listeners.mqtts` (기본으로 켜짐, 포트 8883) | MQTT over TLS |
   | `listeners.mqtt` (포트 1883) | 평문 MQTT |
   | `listeners.ws` (포트 8080), `listeners.wss` (포트 8081) | MQTT over WebSocket(TLS 미사용, TLS 사용 순서) |
   | `auth.passwordFile`, `auth.aclFile` (기본으로 켜짐) | `auth.existingSecret`의 키 `password_file` 및 `acl_file` |
   | `auth.allowAnonymous` (기본으로 꺼짐) | 모든 클라이언트 리스너의 `listener_allow_anonymous` |
   | `mqttTLS.existingSecret` | `mqtts` 및 `wss`용 `kubernetes.io/tls` Secret |

   기존 설치에서 이전한다면 비밀번호 파일과 ACL 파일을 가져오고, 클라이언트가 연결하는 리스너를 활성화하세요. 예를 들어 `--set listeners.mqtt.enabled=true`를 지정하면 1883의 평문 MQTT가 계속 작동합니다. MQTT 클라이언트가 사용하는 이름을 DNS SAN에 포함하는 서버 인증서를 사용하세요. 첫 비공개 테스트에서 `mosquitto_passwd -c password_file device`를 실행하면 비밀번호를 묻고 **새 파일을 만듭니다**. ACL 파일에 `user device`와 `topic readwrite devices/device/#`를 각각 다른 줄에 적으면, 해당 계정은 자기 테스트 토픽 트리에만 접근할 수 있습니다.

   ```sh
   kubectl create namespace mqtt
   kubectl -n mqtt create secret generic mqtt-policy --from-file=password_file --from-file=acl_file
   kubectl -n mqtt create secret tls mqtt-listener --cert=server-chain.pem --key=server.key
   ```

3. 저장소 루트에서 설치하세요. 기본 구성에는 **스케줄링 가능한 워커 세 개와 PVC 세 개**가 필요합니다. 그래야 롤링 재시작 중에도 과반을 유지합니다. 워커가 하나라면 처음 설치할 때 `--set replicaCount=1`을 추가하세요. 클라이언트 연결을 받는 브로커 두 개와 세 번째 voter를 사용하려면 `--set replicaCount=2,additionalVoter.enabled=true`를 지정하세요.

   ```sh
   helm upgrade --install mqtt ./deploy/helm/mqextended -n mqtt \
     --set-string image.repository="$repo" --set-string image.tag="$tag" \
     --set-string auth.existingSecret=mqtt-policy --set-string mqttTLS.existingSecret=mqtt-listener \
     --set-string storage.storageClassName=gp3 --wait --timeout 10m
   kubectl -n mqtt get pods,pvc,certificates
   ```

기본 MQTT 엔드포인트는 비공개 Service `mqtt.mqtt.svc`입니다. 활성화한 리스너마다 포트가 하나씩 있습니다. EKS Auto Mode가 관리하는 **내부** NLB를 통해 이 엔드포인트를 노출하려면 설치할 때 `-f`로 아래 값 파일을 추가하세요. AWS Load Balancer Controller를 사용한다면 `service.k8s.aws/nlb`를 `eks.amazonaws.com/nlb` 대신 사용하세요. 내부 로드 밸런서용 태그가 붙은 프라이빗 서브넷을 사용하고, 인증서의 DNS 이름이 NLB를 가리키게 하세요. NLB는 TCP 트래픽을 브로커로 전달하고, TLS는 브로커에서 직접 종료합니다. 포트 7000과 HTTP API는 노출되지 않습니다.

```yaml
service:
  type: LoadBalancer
  loadBalancerClass: eks.amazonaws.com/nlb
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
```

## 재시작과 업그레이드

각 voter에는 번호가 붙은 StatefulSet, 변경되지 않는 피어 Service IP, PVC, 고유한 `mqx-node-<id>` 인증서가 할당됩니다. cert-manager가 릴리스별 CA로 피어 인증서를 발급합니다. 어느 Pod에도 CA 서명 키나 다른 voter의 개인 키를 제공하지 않습니다. voter가 쿼럼을 형성할 수 있도록 피어 Service는 voter Pod가 Ready 상태가 되기 전에 해당 Pod의 주소를 게시합니다. MQTT를 처리하는 Pod 중 Ready 상태인 것만 MQTT Service에 포함됩니다.

차트는 10초마다 루프백의 `/api/v1/mqx/live`를 검사합니다. 시작 프로브는 WAL 재생에 최대 30분(실패 180회)을 허용합니다. 시작 후에는 활성 상태 프로브가 연속 18회(약 3분) 실패하면 컨테이너를 재시작합니다. 어느 프로브에도 쿼럼은 필요하지 않습니다. MQTT 라우팅에는 계속 `/api/v1/mqx/ready`를 사용합니다.

네임스페이스, 릴리스 이름, 피어 Service, CA, PVC를 유지하세요. Pod를 재시작하되 Service는 재시작하지 **마세요**. 숫자 형식의 피어 IP는 커밋된 멤버십의 일부입니다. `helm uninstall`은 Service를 제거하므로, PVC만 보존해서는 새로 설치해도 안전하게 복원할 수 없습니다. 설치 환경을 잃었다면 [콜드 복원 절차](../operate/backup-and-restore.md#콜드-백업과-복원)를 따르세요.

기존 클러스터의 크기를 바꿀 때 HPA, `kubectl scale`, Helm 복제본 수 변경을 사용하지 마세요. 차트는 토폴로지를 바꾸는 업그레이드를 거부합니다. 크기를 바꾸려면 [멤버십 변경](../operate/cluster.md#멤버십-변경)을 별도로 계획하세요.

StatefulSet은 `OnDelete`를 사용하므로 개별 컨트롤러들이 모든 voter를 한꺼번에 재시작할 수 없습니다. 차트 업그레이드로 Pod 템플릿이 바뀌면(새 이미지, 설정 또는 리소스 요청) 브로커가 30초마다 Kubernetes API를 확인합니다. StatefulSet 컨트롤러들이 모두 같은 Helm 릴리스 리비전을 반영하면, 이전 템플릿의 Pod를 실행하는 voter 하나가 자기 Pod를 교체합니다. 팔로워를 ID 오름차순으로 먼저 교체하고 Raft 리더는 마지막에 교체하므로, 롤아웃 중 리더는 한 번만 바뀝니다. 해당 voter는 모든 voter Pod가 존재하고 종료 중이 아닌 Ready 상태이며, 자신이 파악한 멤버십에서 모든 voter가 Alive이고, 리더가 확인되며, 자신의 서비스 리스가 유효할 때까지 기다립니다. 정보가 누락되거나 API 오류가 나면 롤아웃이 일시 중지됩니다. 브로커 로그에서 `Kubernetes voter rollout`을 확인하세요. 모든 Pod가 해당 StatefulSet의 업데이트 리비전에 도달하고 Ready 상태가 된 뒤에 다음 업그레이드를 시작하세요.

MQExtended를 업그레이드하려면 새 차트와 이미지로 `helm upgrade`를 실행하고, 네임스페이스, 릴리스 이름, PVC를 그대로 두세요. 롤아웃이 voter를 한 번에 하나씩 새 릴리스로 교체합니다. 클러스터는 서비스를 계속하고 세션, 큐, retained 메시지를 유지합니다. `helm rollback`도 같은 방식으로 롤백합니다. 상태 버전과 더 이상 롤백할 수 없는 시점은 [업그레이드](../operate/upgrades.md)에서 설명합니다.

교체된 Pod를 시작할 수 없으면 그 자리에서 롤아웃이 중단되고 다른 voter는 이전 릴리스로 남습니다. `helm rollback`을 실행하거나 문제를 수정한 뒤 `helm upgrade`를 실행하고, 해당 Pod 하나만 삭제하세요(`kubectl delete pod <release>-node-<id>-0`). 실행 중이지 않은 브로커는 자기 Pod를 교체할 수 없으며, 어떤 voter도 다른 voter의 Pod를 삭제할 수 없습니다.

Pod를 직접 교체하려면 `rollout.automatic=false`로 설정하세요. **한 번에 Pod 하나만** 교체하세요. 리더보다 팔로워를 먼저 교체하고, 교체한 Pod가 Ready 상태가 된 뒤에 다음 Pod를 교체하세요. voter가 하나 또는 두 개인 클러스터는 하나를 재시작하는 동안 Raft 과반을 잃으므로 여전히 유지보수 중단이 발생합니다.

마운트된 Secret의 내용을 업데이트할 때는 재시작할 필요가 없습니다. kubelet이 업데이트된 Secret을 Pod에 반영하면(일반적으로 1분 이내) 브로커가 새 연결에 사용할 [갱신된 인증서를 불러옵니다](../operate/cluster.md#설정). 브로커는 `..data` 아래의 원자적 파일 교체를 감지하고 시그널 없이 `auth.existingSecret`의 [설정된 비밀번호 파일과 ACL 파일을 다시 불러옵니다](../reference/mosquitto-compatibility.md#의도적-차이).

중단 예산은 자발적 축출로 과반을 잃지 않도록 보호합니다. 따라서 voter가 하나 또는 두 개인 토폴로지에서는 워커 드레인이 막힐 수 있습니다. 브로커의 쿼럼을 낮추는 대신 중단 시간을 계획하세요. 중단 예산은 물리적인 노드 장애를 막지 못합니다.
