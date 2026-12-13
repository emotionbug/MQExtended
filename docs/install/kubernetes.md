# Install on Kubernetes

The chart runs two brokers behind one Service. Each Pod uses the same external [database](../operate/cluster.md) and a different node ID. No broker PVC, peer certificate or Kubernetes API permission is needed. Use a separate database for each release.

## Install

Build the broker image from the repository Dockerfile or use an image you already trust. For Oracle, include Oracle Instant Client in the image. Prepare the connection file and database CA, a TLS certificate for the client hostname and Mosquitto-format `password_file` and `acl_file`.

```sh
kubectl create secret generic broker-db --from-file=database.conf --from-file=ca.crt=db-ca.pem
kubectl create secret generic broker-auth --from-file=password_file --from-file=acl_file
kubectl create secret tls broker-tls --cert=server.crt --key=server.key
```

Save the following as `values.yaml` and set your image and tag:

```yaml
image:
  repository: registry.example.org/mqextended
  tag: "1.0.0"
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
If the DBA creates tables, set `schemaMode: manual` under `database` and [apply the SQL](../operate/cluster.md#apply-the-sql-yourself) before `helm upgrade --install`. The Pods need only the broker login, not the DBA password.

```sh
helm upgrade --install mqtt deploy/helm/mqextended -f values.yaml --wait
kubectl get pods,service -l app.kubernetes.io/instance=mqtt
```

The default client endpoint is `mqtt:8883` inside the namespace. Set `service.type: LoadBalancer` for an external address. The chart also supports `listeners.mqtt`, `listeners.ws` and `listeners.wss`. Port 9883 is reserved for loopback health probes. Set root MQTT limits under `brokerOptions` using native YAML types.

On EKS, give an existing service account the [database role](../operate/cluster.md#aws). Remove the password from `database.conf` and add `serviceAccountName: mqtt` at the top level, plus `auth: iam` and `region: us-east-1` under `database`. For Oracle, set `database.auth: secrets_manager`, `database.secretId` and `database.useCA: false`. Include Oracle Net files in the database Secret, mounted at `/etc/mqextended/database` (`TNS_ADMIN`).

## Restart and upgrade

Change the tag in `values.yaml` and repeat `helm upgrade --install`. The StatefulSet replaces one Pod at a time. A Pod must become ready before the next is stopped. Check `kubectl rollout status statefulset/mqtt`. If a Pod crashed, its replacement may need to wait for the database lease to expire. Change `replicaCount` to scale. One replica cannot serve clients while it restarts.

Updating the client TLS Secret reloads the certificate in place. For a database Secret change, run `kubectl rollout restart statefulset/mqtt`. Back up the database before [upgrading](../operate/upgrades.md). Removing the Helm release leaves the external database intact.
