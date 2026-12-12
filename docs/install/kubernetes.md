# Install on Kubernetes

This page installs an MQExtended cluster on Amazon EKS with the [Helm chart](../../deploy/helm/mqextended). The chart sets the brokers up so that they find each other: you do not enter node IDs, peer addresses or peer keys.

## Topology

Decide how many brokers to run **when you first install**. A voter is a broker that takes part in agreeing on changes. The cluster keeps working while more than half of the voters are up.

| Helm values | Pods serving MQTT | Voters | If one voter stops |
| --- | ---: | ---: | --- |
| `replicaCount=1` | 1 | 1 | No service until that Pod restarts with its PVC. |
| `replicaCount=2` | 2 | 2 | The remaining Pod carries on alone after the quorum-loss timeout ([automatic recovery](../operate/cluster.md#automatic-recovery)). With `autoRecover.enabled=false`, writes stop and new clients are refused until the missing voter restarts with its PVC. |
| `replicaCount=2,additionalVoter.enabled=true` | 2 | 3 | The remaining majority keeps serving. If one MQTT Pod fails, **the other MQTT Pod and the additional voter** can still commit writes. |
| Default (`replicaCount=3`) | 3 | 3 | The two remaining Pods keep serving. Any voter can take MQTT traffic. |

[Automatic recovery](../operate/cluster.md#automatic-recovery) is on in every topology. Set `autoRecover.enabled=false` if you would rather wait for the lost voters than give up writes that only they received.

The additional voter holds a full copy of the data; it is not a lightweight witness. Give each voter its own worker node and volume. To survive the loss of an availability zone, spread workers and voters over zones. An EBS volume can only be attached in its own zone, so a single-Pod install cannot move to another zone.

## Install

### Before you start

You need:

- an IPv4 EKS cluster and Helm 3;
- [cert-manager](https://cert-manager.io/docs/installation/helm/);
- an [EBS CSI StorageClass](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html) with `WaitForFirstConsumer`. [EKS Auto Mode](https://docs.aws.amazon.com/eks/latest/userguide/create-storage-class.html) uses the provisioner `ebs.csi.eks.amazonaws.com`; clusters with the standard EBS CSI driver use `ebs.csi.aws.com`. In the commands below, use the name of the StorageClass, not the name of the provisioner;
- worker nodes that can pull from your image registry;
- a `kubectl` context that points at the target cluster.

### Steps

1. Build the image from this checkout and push it to an existing ECR repository. Choose the architecture of the worker nodes (`linux/arm64` for Graviton). Use a new tag for each build.

   ```sh
   region=us-east-1
   repo=$(aws ecr describe-repositories --region "$region" --repository-names mqextended \
     --query 'repositories[0].repositoryUri' --output text)
   tag=$(git rev-parse HEAD)
   aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "${repo%%/*}"
   docker buildx build --platform linux/amd64 -t "$repo:$tag" --push .
   ```

   For a smaller image without external authentication or KMS plugins, add `--build-arg MQX_LITE=true` to `docker buildx build`. The chart's password and ACL files work in either image.

2. Choose the listeners your devices already use and create their secrets. The chart writes the broker's JSON configuration for you. Every client listener you enable uses the same password and ACL files.

   | Values | Listener |
   | --- | --- |
   | `listeners.mqtts` (default on, port 8883) | MQTT over TLS |
   | `listeners.mqtt` (port 1883) | Plain MQTT |
   | `listeners.ws` (port 8080), `listeners.wss` (port 8081) | MQTT over WebSocket, without and with TLS |
   | `auth.passwordFile`, `auth.aclFile` (default on) | Keys `password_file` and `acl_file` of `auth.existingSecret` |
   | `auth.allowAnonymous` (default off) | `listener_allow_anonymous` for every client listener |
   | `mqttTLS.existingSecret` | `kubernetes.io/tls` Secret for `mqtts` and `wss` |

   If you are moving an existing installation, bring its password and ACL files and enable the listeners its clients connect to. For example, `--set listeners.mqtt.enabled=true` keeps plain MQTT on 1883 working. Use a server certificate whose DNS SAN covers the name your MQTT clients use.

   For a first private test, `mosquitto_passwd -c password_file device` asks for a password **and creates a new file**. An ACL with `user device` and `topic readwrite devices/device/#` on separate lines limits that account to its own test topics.

   ```sh
   kubectl create namespace mqtt
   kubectl -n mqtt create secret generic mqtt-policy --from-file=password_file --from-file=acl_file
   kubectl -n mqtt create secret tls mqtt-listener --cert=server-chain.pem --key=server.key
   ```

3. Install from the repository root. The default needs **three schedulable workers and three PVCs**, so that a majority stays up during a rolling restart. For a single worker, add `--set replicaCount=1` on first install. For two brokers that serve clients and a third voter, use `--set replicaCount=2,additionalVoter.enabled=true`.

   ```sh
   helm upgrade --install mqtt ./deploy/helm/mqextended -n mqtt \
     --set-string image.repository="$repo" --set-string image.tag="$tag" \
     --set-string auth.existingSecret=mqtt-policy --set-string mqttTLS.existingSecret=mqtt-listener \
     --set-string storage.storageClassName=gp3 --wait --timeout 10m
   kubectl -n mqtt get pods,pvc,certificates
   ```

### Reach the brokers

By default, clients connect to the private Service `mqtt.mqtt.svc`, which has one port per enabled listener.

To expose it through an **internal** NLB managed by EKS Auto Mode, add this values file with `-f` when you install. For the AWS Load Balancer Controller, use `service.k8s.aws/nlb` instead of `eks.amazonaws.com/nlb`. Use private subnets tagged for internal load balancers, and point the DNS name in your certificate at the NLB. The NLB forwards TCP to the broker, and the broker handles TLS itself. Port 7000 and the HTTP API are not exposed.

```yaml
service:
  type: LoadBalancer
  loadBalancerClass: eks.amazonaws.com/nlb
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
```

## Restart and upgrade

### What the chart sets up

Each voter gets its own numbered StatefulSet, a peer Service with a fixed IP, a PVC and a certificate named `mqx-node-<id>`. cert-manager issues the peer certificates from a CA that belongs to this Helm release. No Pod receives the CA's signing key or another voter's private key. A peer Service publishes its Pod's address before the Pod is Ready, so the voters can find each other and form a quorum. Only Ready Pods that serve MQTT are added to the MQTT Service.

The chart probes `/api/v1/mqx/live` on loopback every 10 seconds. At startup the probe allows up to 30 minutes (180 failures) for the broker to replay its log. After startup, the container is restarted after 18 failures in a row, about three minutes. Neither probe needs a quorum. Whether a Pod receives MQTT traffic is still decided by `/api/v1/mqx/ready`.

To stop routing new clients to a Pod before it reaches its memory limit, set `brokerOptions.memory_high_watermark` in bytes (for example, `402653184` for 384 MiB). Leave room for queued messages and work in progress. At the threshold the Pod becomes unready, not unhealthy. Set `0` to disable this check.

### Upgrade or roll back

To upgrade MQExtended, run `helm upgrade` with the new chart and image. Keep the namespace, the release name and the PVCs. The brokers then replace themselves with the new release one at a time. The cluster keeps serving and keeps its sessions, queues and retained messages. `helm rollback` goes back the same way. [Upgrades](../operate/upgrades.md) explains when going back is no longer possible.

This is how the rollout proceeds. The StatefulSets use `OnDelete`, so Kubernetes never restarts all voters together. After `helm upgrade` changes the Pod template (a new image, setting or resource request), each broker checks the Kubernetes API every 30 seconds. Once all StatefulSets show the same Helm release revision, one voter with an outdated Pod replaces itself: followers first, in ascending ID order, and the Raft leader last, so a rollout costs one leader change. Before it does so, it waits until every voter Pod exists and is Ready without terminating, every voter is Alive in its membership view, a leader is known, and its own serving lease is valid. Missing information or an API error pauses the rollout. Look for `Kubernetes voter rollout` in the broker logs. Wait until all Pods run their StatefulSet's update revision and are Ready before you start another upgrade.

If a replaced Pod cannot start, the rollout stops there and the other voters stay on the previous release. Run `helm rollback` or a corrected `helm upgrade`, then delete that one Pod (`kubectl delete pod <release>-node-<id>-0`). You have to do this yourself: a broker that is not running cannot replace its own Pod, and no voter may delete another voter's Pod.

To replace Pods yourself, set `rollout.automatic=false`. Replace **one Pod at a time**, followers before the leader, and wait until the new Pod is Ready before you touch the next. With one or two voters, restarting a voter leaves no Raft majority, so expect an interruption.

### What to keep and what to avoid

Keep the namespace, release name, peer Services, CA and PVCs. Restart a Pod, **not** its Service: the peer IP is part of the cluster's committed membership. `helm uninstall` removes the Services, and the PVCs left behind are not enough to bring the cluster back safely with a new install. If you lose an installation, use the [cold restore procedure](../operate/backup-and-restore.md#cold-backup-and-restore).

Do not resize a running cluster with an HPA, `kubectl scale` or a different replica count in Helm. The chart rejects upgrades that change the topology. To resize, plan a [membership change](../operate/cluster.md#changing-membership).

The disruption budget protects a majority of voters from voluntary evictions. With one or two voters this can block a worker drain. Schedule downtime for that instead of lowering the broker's quorum. A disruption budget does not protect against a worker that fails.

### Renewed certificates and password files

Updating the contents of a mounted Secret needs no restart. The kubelet puts the new contents into the Pod, usually within a minute. The broker then [loads the renewed certificates](../operate/cluster.md#configuration) for new connections. It also notices the file swap under `..data` and [reloads the password and ACL files](../reference/mosquitto-compatibility.md#deliberate-deviations) from `auth.existingSecret` without a signal.
