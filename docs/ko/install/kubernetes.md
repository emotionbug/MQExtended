# Kubernetes에 설치

이 문서는 [Helm 차트](../../../deploy/helm/mqextended)로 Amazon EKS에 MQExtended 클러스터를 설치합니다. 브로커들이 서로를 찾도록 차트가 알아서 구성하므로, 노드 ID나 피어 주소, 피어 키를 직접 넣지 않습니다.

## 토폴로지

브로커를 몇 대 실행할지는 **처음 설치할 때** 정하세요. voter는 변경 사항을 합의하는 데 참여하는 브로커입니다. voter의 과반이 살아 있는 동안 클러스터가 동작합니다.

| Helm 값 | MQTT를 받는 Pod | voter | voter 하나가 멈추면 |
| --- | ---: | ---: | --- |
| `replicaCount=1` | 1 | 1 | 그 Pod가 자기 PVC로 다시 시작할 때까지 서비스가 없습니다. |
| `replicaCount=2` | 2 | 2 | 쿼럼 손실 타임아웃이 지나면 남은 Pod가 혼자 서비스를 이어갑니다([자동 복구](../operate/cluster.md#자동-복구)). `autoRecover.enabled=false`이면, 빠진 voter가 자기 PVC로 다시 시작할 때까지 쓰기가 멈추고 새 클라이언트를 받지 않습니다. |
| `replicaCount=2,additionalVoter.enabled=true` | 2 | 3 | 남은 과반이 서비스를 계속합니다. MQTT Pod 하나가 실패해도 **다른 MQTT Pod와 추가 voter**가 쓰기를 커밋할 수 있습니다. |
| 기본값(`replicaCount=3`) | 3 | 3 | 남은 Pod 두 개가 서비스를 계속합니다. 어느 voter든 MQTT 트래픽을 받을 수 있습니다. |

[자동 복구](../operate/cluster.md#자동-복구)는 모든 토폴로지에서 켜져 있습니다. 사라진 voter만 받았던 쓰기를 포기하느니 그 voter가 돌아오기를 기다리겠다면 `autoRecover.enabled=false`로 설정하세요.

추가 voter는 데이터 전체의 사본을 갖습니다. 가벼운 감시 노드(witness)가 아닙니다. voter마다 워커 노드와 볼륨을 따로 주세요. 가용 영역 하나를 잃어도 버티려면 워커와 voter를 여러 영역에 나눠 두세요. EBS 볼륨은 자기 영역에서만 붙일 수 있으므로, Pod가 하나뿐인 설치는 다른 영역으로 옮겨 갈 수 없습니다.

## 설치

### 시작하기 전에

다음이 필요합니다.

- IPv4 EKS 클러스터와 Helm 3
- [cert-manager](https://cert-manager.io/docs/installation/helm/)
- `WaitForFirstConsumer`를 쓰는 [EBS CSI StorageClass](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html). [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/create-storage-class.html)의 프로비저너는 `ebs.csi.eks.amazonaws.com`이고, 표준 EBS CSI 드라이버를 쓰는 클러스터의 프로비저너는 `ebs.csi.aws.com`입니다. 아래 명령에는 프로비저너 이름이 아니라 StorageClass 이름을 쓰세요.
- 이미지 레지스트리에서 이미지를 받을 수 있는 워커 노드
- 대상 클러스터를 가리키는 `kubectl` 컨텍스트

### 단계

1. 이 체크아웃에서 이미지를 빌드해 기존 ECR 리포지토리에 올리세요. 워커 노드의 아키텍처를 고르세요(Graviton은 `linux/arm64`). 빌드할 때마다 새 태그를 쓰세요.

   ```sh
   region=us-east-1
   repo=$(aws ecr describe-repositories --region "$region" --repository-names mqextended \
     --query 'repositories[0].repositoryUri' --output text)
   tag=$(git rev-parse HEAD)
   aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "${repo%%/*}"
   docker buildx build --platform linux/amd64 -t "$repo:$tag" --push .
   ```

2. 기기들이 지금 쓰는 리스너를 고르고 Secret을 만드세요. 브로커의 JSON 설정은 차트가 만들어 줍니다. 켜는 클라이언트 리스너는 모두 같은 비밀번호 파일과 ACL 파일을 씁니다.

   | 값 | 리스너 |
   | --- | --- |
   | `listeners.mqtts`(기본으로 켜짐, 포트 8883) | TLS를 쓰는 MQTT |
   | `listeners.mqtt`(포트 1883) | 평문 MQTT |
   | `listeners.ws`(포트 8080), `listeners.wss`(포트 8081) | MQTT over WebSocket. 각각 TLS 없음, TLS 있음 |
   | `auth.passwordFile`, `auth.aclFile`(기본으로 켜짐) | `auth.existingSecret`의 `password_file` 키와 `acl_file` 키 |
   | `auth.allowAnonymous`(기본으로 꺼짐) | 모든 클라이언트 리스너의 `listener_allow_anonymous` |
   | `mqttTLS.existingSecret` | `mqtts`와 `wss`가 쓰는 `kubernetes.io/tls` Secret |

   기존 설치를 옮기는 경우라면 쓰던 비밀번호 파일과 ACL 파일을 가져오고, 클라이언트가 접속하는 리스너를 켜세요. 예를 들어 `--set listeners.mqtt.enabled=true`를 주면 1883의 평문 MQTT가 계속 동작합니다. 서버 인증서의 DNS SAN에는 MQTT 클라이언트가 쓰는 이름이 들어 있어야 합니다.

   처음 혼자 시험해 볼 때는 `mosquitto_passwd -c password_file device`를 쓰세요. 비밀번호를 묻고 **새 파일을 만듭니다**. ACL에 `user device`와 `topic readwrite devices/device/#`를 각각 한 줄씩 쓰면 그 계정은 자기 테스트 토픽만 쓸 수 있습니다.

   ```sh
   kubectl create namespace mqtt
   kubectl -n mqtt create secret generic mqtt-policy --from-file=password_file --from-file=acl_file
   kubectl -n mqtt create secret tls mqtt-listener --cert=server-chain.pem --key=server.key
   ```

3. 저장소 루트에서 설치하세요. 기본 설정에는 **스케줄 가능한 워커 세 대와 PVC 세 개**가 필요합니다. 그래야 롤링 재시작 중에도 과반이 유지됩니다. 워커가 한 대라면 처음 설치할 때 `--set replicaCount=1`을 붙이세요. 클라이언트를 받는 브로커 두 대에 voter 하나를 더하려면 `--set replicaCount=2,additionalVoter.enabled=true`를 쓰세요.

   ```sh
   helm upgrade --install mqtt ./deploy/helm/mqextended -n mqtt \
     --set-string image.repository="$repo" --set-string image.tag="$tag" \
     --set-string auth.existingSecret=mqtt-policy --set-string mqttTLS.existingSecret=mqtt-listener \
     --set-string storage.storageClassName=gp3 --wait --timeout 10m
   kubectl -n mqtt get pods,pvc,certificates
   ```

### 브로커에 접속하기

기본으로 클라이언트는 비공개 Service `mqtt.mqtt.svc`에 접속합니다. 켜 둔 리스너마다 포트가 하나씩 있습니다.

EKS Auto Mode가 관리하는 **내부** NLB로 노출하려면 설치할 때 아래 values 파일을 `-f`로 추가하세요. AWS Load Balancer Controller를 쓴다면 `eks.amazonaws.com/nlb` 대신 `service.k8s.aws/nlb`를 쓰세요. 내부 로드 밸런서용 태그가 붙은 프라이빗 서브넷을 쓰고, 인증서의 DNS 이름이 NLB를 가리키게 하세요. NLB는 TCP를 브로커로 넘기기만 하고 TLS는 브로커가 직접 처리합니다. 포트 7000과 HTTP API는 노출되지 않습니다.

```yaml
service:
  type: LoadBalancer
  loadBalancerClass: eks.amazonaws.com/nlb
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
```

## 재시작과 업그레이드

### 차트가 만드는 것

voter마다 번호가 붙은 StatefulSet, 고정 IP를 가진 피어 Service, PVC, `mqx-node-<id>`라는 인증서가 하나씩 생깁니다. 피어 인증서는 cert-manager가 이 Helm 릴리스 전용 CA로 발급합니다. 어떤 Pod도 CA의 서명 키나 다른 voter의 개인 키를 받지 않습니다. 피어 Service는 Pod가 Ready가 되기 전에 그 Pod의 주소를 게시합니다. 그래서 voter들이 서로를 찾아 쿼럼을 만들 수 있습니다. MQTT Service에는 MQTT를 받는 Ready 상태의 Pod만 들어갑니다.

차트는 10초마다 루프백으로 `/api/v1/mqx/live`를 확인합니다. 시작할 때는 브로커가 로그를 다시 읽을 수 있도록 최대 30분(실패 180회)을 기다립니다. 시작한 뒤에는 연속 18회, 약 3분 동안 실패하면 컨테이너를 다시 시작합니다. 두 프로브 모두 쿼럼이 필요하지 않습니다. Pod가 MQTT 트래픽을 받을지는 여전히 `/api/v1/mqx/ready`가 정합니다.

### 업그레이드와 롤백

MQExtended를 업그레이드하려면 새 차트와 이미지로 `helm upgrade`를 실행하세요. 네임스페이스, 릴리스 이름, PVC는 그대로 두세요. 그러면 브로커들이 한 번에 하나씩 스스로 새 릴리스로 교체됩니다. 그동안 클러스터는 서비스를 계속하고 세션, 큐, retained 메시지를 유지합니다. `helm rollback`도 같은 방식으로 되돌립니다. 언제부터 되돌릴 수 없는지는 [업그레이드](../operate/upgrades.md)에 있습니다.

롤아웃은 이렇게 진행됩니다. StatefulSet은 `OnDelete`를 쓰므로 Kubernetes가 모든 voter를 한꺼번에 재시작하는 일이 없습니다. `helm upgrade`로 Pod 템플릿(새 이미지, 설정, 리소스 요청)이 바뀌면 각 브로커가 30초마다 Kubernetes API를 확인합니다. 모든 StatefulSet이 같은 Helm 릴리스 리비전을 보이면, 오래된 Pod로 실행 중인 voter 하나가 스스로 교체됩니다. 팔로워가 ID 오름차순으로 먼저 교체되고 Raft 리더가 마지막이라서, 롤아웃 한 번에 리더 변경은 한 번만 일어납니다. 교체하기 전에는 다음을 기다립니다. 모든 voter Pod가 있고, 종료 중이 아니며 Ready일 것, 자신의 멤버십 정보에서 모든 voter가 Alive일 것, 리더를 알고 있을 것, 자신의 서비스 리스가 유효할 것입니다. 정보가 빠져 있거나 API가 오류를 내면 롤아웃이 멈춥니다. 브로커 로그에서 `Kubernetes voter rollout`을 찾아보세요. 다음 업그레이드는 모든 Pod가 StatefulSet의 업데이트 리비전으로 실행되고 Ready가 된 뒤에 시작하세요.

교체된 Pod가 시작하지 못하면 롤아웃은 거기서 멈추고 나머지 voter는 이전 릴리스에 남습니다. `helm rollback`을 하거나 고친 값으로 `helm upgrade`를 한 다음, 그 Pod 하나를 지우세요(`kubectl delete pod <release>-node-<id>-0`). 이 작업은 직접 해야 합니다. 실행 중이 아닌 브로커는 자기 Pod를 교체할 수 없고, voter는 다른 voter의 Pod를 지울 수 없기 때문입니다.

Pod를 직접 교체하려면 `rollout.automatic=false`로 설정하세요. **한 번에 Pod 하나씩**, 팔로워부터 리더 순으로 교체하고, 새 Pod가 Ready가 된 뒤에 다음 Pod로 넘어가세요. voter가 한두 개뿐이면 하나를 재시작하는 동안 Raft 과반이 없으므로 서비스가 잠시 끊깁니다.

### 지킬 것과 피할 것

네임스페이스, 릴리스 이름, 피어 Service, CA, PVC를 유지하세요. 재시작할 때는 Service가 **아니라** Pod를 재시작하세요. 피어 IP는 클러스터가 커밋한 멤버십의 일부입니다. `helm uninstall`은 Service를 지웁니다. 남은 PVC만으로는 새로 설치해서 클러스터를 안전하게 되살릴 수 없습니다. 설치를 잃었다면 [콜드 복원 절차](../operate/backup-and-restore.md#콜드-백업과-복원)를 쓰세요.

실행 중인 클러스터의 크기를 HPA, `kubectl scale`, Helm의 replica 수 변경으로 바꾸지 마세요. 차트는 토폴로지를 바꾸는 업그레이드를 거부합니다. 크기를 바꾸려면 [멤버십 변경](../operate/cluster.md#멤버십-변경)을 따로 계획하세요.

disruption budget은 자발적 축출(eviction)로부터 voter 과반을 보호합니다. voter가 한두 개일 때는 이 때문에 워커 드레인이 막힐 수 있습니다. 그럴 때는 브로커의 쿼럼을 낮추지 말고 중단 시간을 잡으세요. disruption budget은 워커 장애까지 막아 주지는 않습니다.

### 갱신된 인증서와 비밀번호 파일

마운트한 Secret의 내용을 바꿀 때는 재시작이 필요 없습니다. kubelet이 새 내용을 Pod에 넣어 주며, 보통 1분 안에 끝납니다. 그러면 브로커가 새 연결부터 [갱신된 인증서를 불러옵니다](../operate/cluster.md#설정). 또 `..data` 아래에서 파일이 교체된 것을 감지해, 시그널 없이도 `auth.existingSecret`의 [비밀번호 파일과 ACL 파일을 다시 불러옵니다](../reference/mosquitto-compatibility.md#의도적-차이).
