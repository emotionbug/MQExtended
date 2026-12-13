# Install on Kubernetes

The [Helm chart](../../deploy/helm/mqextended/) runs a StatefulSet behind one client Service. It defaults to two brokers and MQTT over TLS. It uses an **external SQL database**; it does not install a database or allocate a broker PVC. EKS is optional.

## Prepare the database and image

- Use a [writable database](../operate/cluster.md) dedicated to this deployment. Do not point independent releases at the same database. Pod `mqtt-0` gets node ID 1, `mqtt-1` gets 2, and so on.
- Build the [image](../../Dockerfile) from the same checkout as the chart and publish it to a registry your cluster can pull from. Use an immutable tag. For Oracle, add Oracle Client libraries to the image.
- Run the commands below from the repository root, with Helm and `kubectl` targeting the same cluster and namespace. The example uses release name `mqtt`.

## Create the Secrets

Prepare these files locally. Do not put passwords or private keys in Helm values.

| Secret | Files |
| --- | --- |
| `broker-db` | [database.conf](../operate/cluster.md#configuration) and the database CA `db-ca.pem` for the example below |
| `broker-auth` | Mosquitto-format `password_file` and `acl_file` for MQTT clients |
| `broker-tls` | `server.crt` and `server.key` for the DNS name clients use, including `mqtt` if they connect by that name |

```sh
kubectl create secret generic broker-db --from-file=database.conf --from-file=ca.crt=db-ca.pem
kubectl create secret generic broker-auth --from-file=password_file --from-file=acl_file
kubectl create secret tls broker-tls --cert=server.crt --key=server.key
```

If the database CA is already trusted, omit `--from-file=ca.crt=db-ca.pem` and set `database.useCA: false`.

## Set Helm values

Save this as `values.yaml`. Replace the example image name and tag. The chart generates the broker JSON, including the connection file path and each node ID.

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

- For a DBA-managed installation, [apply the SQL and grants](../reference/database.md#apply-the-sql-yourself) before starting the Pods and set `database.schemaMode: manual`. Never mount DBA credentials.
- `auth` controls MQTT clients. `database.auth` controls how the broker logs in to SQL. They are independent.
- The default Service is `ClusterIP`. Set `service.type: LoadBalancer` for an external address. Other listener choices are `listeners.mqtt`, `listeners.ws` and `listeners.wss`. Keep private traffic off unencrypted listeners.
- Use `setTcpNoDelay` for TCP_NODELAY and `brokerOptions` for supported [broker limits](../operate/configuration.md#shared-settings). Use YAML numbers and booleans, not quoted strings. See [defaults](../../deploy/helm/mqextended/values.yaml) and the [allowed keys](../../deploy/helm/mqextended/values.schema.json).

## AWS database login

On EKS, associate an existing ServiceAccount with the [database role](../operate/cluster.md#aws). Remove the password from `database.conf`. For RDS PostgreSQL, MySQL or MariaDB, merge these values into the example **before** installation:

```yaml
serviceAccountName: mqtt
database:
  auth: iam
  region: us-east-1
```

For RDS Oracle, use `engine: oracle`, `auth: secrets_manager`, `secretId` and `useCA: false` under `database`. Include the Oracle Net configuration and wallet in `broker-db`; the chart sets `TNS_ADMIN` to its mount at `/etc/mqextended/database`.

## Install and check

```sh
helm upgrade --install mqtt deploy/helm/mqextended -f values.yaml --wait
kubectl rollout status statefulset/mqtt
kubectl get pods,service -l app.kubernetes.io/instance=mqtt
kubectl logs mqtt-0 -c broker
```

Expect two ready Pods with the default replica count. From inside the namespace, connect to `mqtt:8883` using a client with the server CA, a valid password and permission to publish and subscribe to a test topic. Verify that a subscription receives a message. If a Pod fails to start, check its logs against [database errors](../operate/cluster.md#failure-and-recovery).

The chart reserves port 9883 for loopback [health checks](../operate/monitoring.md#http-api). Its ACL permits `/api/v1/mqx/live` and `/api/v1/mqx/ready` only. The Service does not expose this port or `/metrics`.

## Restart and upgrade

Check [compatibility and backups](../operate/upgrades.md#before-you-upgrade) first. Change `image.tag` in `values.yaml` and repeat the install and rollout commands. Kubernetes replaces one Pod at a time, waiting for readiness. With one replica, a restart interrupts service. After a crash the replacement may have to wait for the old lease to expire.

| Change | Action |
| --- | --- |
| Number of brokers | Change `replicaCount` and run Helm again. |
| TLS certificate or MQTT password/ACL contents | Update the mounted Secret. Allow time for Kubernetes to project it and the broker to [reload the files](../operate/configuration.md#reload-or-restart). |
| Connection file or database CA contents | Update the Secret, run `kubectl rollout restart statefulset/mqtt`, then check rollout status. |
| Shared limits | Check [which settings are stored in SQL](../operate/configuration.md#shared-settings). A Pod restart alone does not replace committed limits. |

Removing the Helm release leaves the external database intact. A Helm rollback does not restore database contents.
