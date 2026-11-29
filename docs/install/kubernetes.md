# Install on Kubernetes

Use the [Helm chart](../../deploy/helm/mqextended) to install and run a new MQExtended cluster on Amazon EKS. The chart starts the cluster without asking for node IDs, peer IPs or peer keys.

## Topology

Pick the topology **at first install**:

| Helm values | MQTT-serving Pods | Total voters | If one voter stops |
| --- | ---: | ---: | --- |
| `replicaCount=1` | 1 | 1 | No service until that Pod restarts with its PVC. |
| `replicaCount=2` | 2 | 2 | The remaining Pod continues alone after the quorum-loss timeout ([automatic recovery](../operate/cluster.md#automatic-recovery)). With `autoRecover.enabled=false`, there is no quorum for writes and admission closes until the missing voter restarts with its PVC. |
| `replicaCount=2,additionalVoter.enabled=true` | 2 | 3 | The remaining majority serves MQTT. If one serving Pod fails, **one MQTT Pod plus the additional voter** can still commit writes. |
| Default (`replicaCount=3`) | 3 | 3 | The two survivors keep serving; any voter can receive MQTT traffic. |

[Automatic recovery](../operate/cluster.md#automatic-recovery) is on in every topology. Set `autoRecover.enabled=false` to wait for quorum instead of giving up writes that only reached the lost side.

The additional voter is a full replica, not a lightweight witness. Give each voter its own schedulable worker and volume. Spread workers and voters across availability zones if you need to survive loss of a zone. An EBS volume can reattach only in its own zone; a singleton cannot fail over across zones.

## Install

Use an IPv4 EKS cluster with Helm 3, [cert-manager](https://cert-manager.io/docs/installation/helm/), and an [EBS CSI StorageClass](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html) with `WaitForFirstConsumer`. [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/create-storage-class.html) uses provisioner `ebs.csi.eks.amazonaws.com`; clusters with the standard EBS CSI driver use `ebs.csi.aws.com`. Use the actual StorageClass name, not the provisioner name. Allow worker access to the image registry. These steps assume your `kubectl` context points at the target cluster.

1. Build the image from this checkout and push it to an existing ECR repository. Choose the architecture of the worker nodes (`linux/arm64` for Graviton). Use a new tag for each build.

   ```sh
   region=us-east-1
   repo=$(aws ecr describe-repositories --region "$region" --repository-names mqextended \
     --query 'repositories[0].repositoryUri' --output text)
   tag=$(git rev-parse HEAD)
   aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "${repo%%/*}"
   docker buildx build --platform linux/amd64 -t "$repo:$tag" --push .
   ```

2. Choose the client listeners your devices already use, then create their secrets. The chart renders JSON broker configuration; each enabled client listener uses the same password and ACL files.

   | Values | Listener |
   | --- | --- |
   | `listeners.mqtts` (default on, port 8883) | MQTT over TLS |
   | `listeners.mqtt` (port 1883) | Plain MQTT |
   | `listeners.ws` (port 8080), `listeners.wss` (port 8081) | MQTT over WebSocket, without and with TLS |
   | `auth.passwordFile`, `auth.aclFile` (default on) | Keys `password_file` and `acl_file` of `auth.existingSecret` |
   | `auth.allowAnonymous` (default off) | `listener_allow_anonymous` for every client listener |
   | `mqttTLS.existingSecret` | `kubernetes.io/tls` Secret for `mqtts` and `wss` |

   For an existing installation, import its password and ACL files and enable the listeners its clients connect to; for example `--set listeners.mqtt.enabled=true` keeps plain MQTT on 1883 working. Use a server certificate whose DNS SAN covers the name your MQTT clients use. For a first private test, `mosquitto_passwd -c password_file device` prompts for a password **and creates a new file**; an ACL containing `user device` and `topic readwrite devices/device/#` on separate lines restricts that account to its test topic tree.

   ```sh
   kubectl create namespace mqtt
   kubectl -n mqtt create secret generic mqtt-policy --from-file=password_file --from-file=acl_file
   kubectl -n mqtt create secret tls mqtt-listener --cert=server-chain.pem --key=server.key
   ```

3. Install from the repository root. The default needs **three schedulable workers and three PVCs** so a rolling restart preserves a majority. For a single worker, append `--set replicaCount=1` on first install. For two client-facing brokers and a third voter, use `--set replicaCount=2,additionalVoter.enabled=true`.

   ```sh
   helm upgrade --install mqtt ./deploy/helm/mqextended -n mqtt \
     --set-string image.repository="$repo" --set-string image.tag="$tag" \
     --set-string auth.existingSecret=mqtt-policy --set-string mqttTLS.existingSecret=mqtt-listener \
     --set-string storage.storageClassName=gp3 --wait --timeout 10m
   kubectl -n mqtt get pods,pvc,certificates
   ```

The default MQTT endpoint is the private Service `mqtt.mqtt.svc`, with one port per enabled listener. To expose it through an **internal** NLB managed by EKS Auto Mode, include this values file with `-f` on install. Use `service.k8s.aws/nlb` instead of `eks.amazonaws.com/nlb` for the AWS Load Balancer Controller. Use private subnets tagged for internal load balancers and point your certificate's DNS name at the NLB. The NLB forwards TCP to the broker, which terminates TLS itself; port 7000 and the HTTP API are not exposed.

```yaml
service:
  type: LoadBalancer
  loadBalancerClass: eks.amazonaws.com/nlb
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
```

## Restart and upgrade

Each voter gets a numbered StatefulSet, a stable peer Service IP, a PVC and its own `mqx-node-<id>` certificate. cert-manager issues peer certificates from a release-specific CA; no Pod receives the CA signing key or another voter's private key. The peer Services publish addresses before readiness so the voters can form a quorum. Only Ready serving Pods enter the MQTT Service.

The chart probes `/api/v1/mqx/live` on loopback every 10 seconds. The startup probe gives WAL replay up to 30 minutes (180 failures); after startup, the liveness probe restarts the container after 18 consecutive failures (about three minutes). Neither probe requires quorum. MQTT routing still uses `/api/v1/mqx/ready`.

Keep the namespace, release name, peer Services, CA and PVCs. Restart a Pod, **not** its Service: a numeric peer IP is part of committed membership. `helm uninstall` removes Services; retained PVCs alone do not make a new install a safe restore. Use the [cold restore procedure](../operate/backup-and-restore.md#cold-backup-and-restore) for a lost installation.

Do not use an HPA, `kubectl scale`, or a change to Helm replica counts to resize an existing cluster. The chart rejects topology-changing upgrades. To resize, plan a [membership change](../operate/cluster.md#changing-membership) separately.

StatefulSets use `OnDelete` so their independent controllers cannot restart all voters together. After a chart upgrade changes the Pod template (a new image, setting or resource request), the brokers check the Kubernetes API every 30 seconds. Once the StatefulSet controllers have caught up with the same Helm release revision, one voter running an outdated Pod replaces itself: followers first in ascending ID order, the Raft leader last, so a rollout costs one leader change. It waits for every voter Pod to exist and be Ready without terminating, for every voter to be Alive in its membership view, for a known leader, and for its own serving lease to be valid. Missing information or an API error pauses the rollout. Look for `Kubernetes voter rollout` in the broker logs. Wait for all Pods to reach their StatefulSets' update revisions and become Ready before starting another upgrade.

To upgrade MQExtended, run `helm upgrade` with the new chart and image, and keep the namespace, release name and PVCs. The rollout replaces the voters with the new release one at a time; the cluster keeps serving and keeps its sessions, queues and retained messages. `helm rollback` rolls back the same way. [Upgrades](../operate/upgrades.md) explains state versions and when a rollback stops being possible.

If a replaced Pod cannot start, the rollout stops there and the other voters stay on the previous release. Run `helm rollback` or a corrected `helm upgrade`, then delete that one Pod (`kubectl delete pod <release>-node-<id>-0`). A broker that is not running cannot replace its own Pod, and no voter may delete another voter's Pod.

Set `rollout.automatic=false` to replace Pods yourself. Replace **one Pod at a time**, followers before the leader, and wait until the replacement is Ready before touching another. A one- or two-voter cluster still has a maintenance interruption because restarting one voter leaves no Raft majority.

Updating the contents of a mounted Secret needs no restart. After the kubelet projects the updated Secret into the Pod (typically within a minute), the broker [loads renewed certificates](../operate/cluster.md#configuration) for new connections. The broker detects the atomic file swap under `..data` and [reloads configured password and ACL files](../reference/mosquitto-compatibility.md#deliberate-deviations) from `auth.existingSecret` without a signal.

The disruption budget protects a majority from voluntary evictions. A worker drain can therefore block for a one- or two-voter topology; schedule downtime rather than lowering the broker's quorum. A disruption budget does not prevent physical node failures.

