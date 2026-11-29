# AWS IoT HTTPS endpoint

MQExtended can serve selected AWS IoT control-plane and data-plane REST APIs alongside its MQTT listeners. It is off by default. The HTTPS listener is separate from the MQTT, WebSocket, and broker diagnostics listeners. Enabling it does not change their authentication.

For separately installed customer-managed MQTT, WSS, and HTTPS listeners, see [AWS IoT domains](aws-iot-domains.md).

Use the [policy guide](aws-iot-policies.md) for principal and group authorization, [custom authorizers](aws-iot-authorizers.md) for Lambda authentication, the [CA guide](aws-iot-ca.md) for registration, [registry events](aws-iot-events.md) and [connection events](aws-iot-lifecycle.md) for MQTT notifications, and the [SQL reference](aws-iot-sql.md) for rule expressions. These are local implementations of specific AWS interfaces, not an AWS-managed control plane.

For claim-based enrollment, see [Fleet Provisioning](aws-iot-provisioning.md) and the optional [certificate provider](aws-iot-certificate-provider.md) for fleet CSR signing. For confirmed rule webhooks, see [HTTPS rule destinations](aws-iot-destinations.md).

To send broker activity to an approved CloudWatch Logs stream, see [IoT V2 logging](aws-iot-logging.md).

## Try it locally

Use a shell as the user who runs MQExtended. The example uses only loopback and made-up AWS credentials. It does not require an AWS account.

Create a short-lived test CA and server certificate in a private directory:

```sh
umask 077
mkdir -p "$HOME/mqx-iot-local"
cd "$HOME/mqx-iot-local"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj '/CN=MQExtended test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
  -keyout server.key -out server.csr
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 7 -extfile server.ext -out server.pem
```

Save `iot.json` in that directory:

```json
{
  "bind": "127.0.0.1:8843",
  "endpoint_address": "127.0.0.1:8843",
  "certfile": "server.pem",
  "keyfile": "server.key",
  "region": "us-east-1",
  "account": "123456789012",
  "credentials": [
    {
      "access_key": "MQXLOCALACCESS01",
      "secret_key": "mqx-local-only-private-0123456789abcd",
      "allow": [
        { "action": "iot:DescribeEndpoint", "resource": "*" },
        { "action": "iot:CreateThing", "resource": "*" },
        { "action": "iot:DescribeThing", "resource": "arn:aws:iot:us-east-1:123456789012:thing/demo" },
        { "action": "iot:Publish", "resource": "arn:aws:iot:us-east-1:123456789012:topic/demo/events" }
      ]
    }
  ]
}
```

Create the main broker configuration and start the broker:

```sh
printf '{"aws_iot_config":"%s/iot.json"}\n' "$PWD" > broker.json
mqextended -c broker.json
```

In another shell, run AWS CLI commands against the local HTTPS listener. Always pass the endpoint override and CA bundle; do not disable TLS verification.

```sh
cd "$HOME/mqx-iot-local"
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
export AWS_ACCESS_KEY_ID=MQXLOCALACCESS01
export AWS_SECRET_ACCESS_KEY=mqx-local-only-private-0123456789abcd
export AWS_EC2_METADATA_DISABLED=true AWS_PAGER=''
aws_local() {
  aws --region us-east-1 --endpoint-url https://127.0.0.1:8843 \
    --ca-bundle "$PWD/ca.pem" "$@"
}
aws_local iot describe-endpoint --endpoint-type iot:Data-ATS
aws_local iot create-thing --thing-name demo
aws_local iot describe-thing --thing-name demo
aws_local iot describe-thing --thing-name other  # denied by the exact ARN grant
printf 'hello from HTTPS\n' > payload
aws_local iot-data publish --topic demo/events --payload fileb://payload
```

`describe-endpoint` returns `127.0.0.1:8843`. `describe-thing` returns the stored `demo` thing. A successful `publish` has no output; an MQTT subscriber already subscribed to `demo/events` receives the payload. To persist local state across a standalone restart, also set `"persistence": true` in `broker.json`.

The loopback-only [AWS SDK smoke script](../scripts/test-iot-sdk.py) exercises the same endpoint with signed SDK requests. It requires `boto3` and `paho-mqtt` 2.x.

## Configure it for your deployment

Use an absolute `aws_iot_config` path in the main broker JSON. Relative server `certfile`, `keyfile`, and device CA paths resolve against the IoT JSON directory. `bind` is a numeric IPv4 or bracketed IPv6 address and a nonzero port. `endpoint_address` is the signed DNS/IP authority clients use, including the port for a nondefault HTTPS port, not a URL. Its host must match the server certificate. `DescribeEndpoint` is a control-plane call; it returns this authority for `iot:Data-ATS`, `iot:Data`, `iot:Jobs`, or an omitted type. For `iot:CredentialProvider`, it returns the separate mTLS listener's authority only when that listener is configured. It does not provision an endpoint.

The endpoint accepts the signed host with or without an explicit HTTPS port `443`. Nondefault ports must match. Sign the `Host` value actually sent; the broker does not rewrite it when checking the signature.

Use dedicated local keys, not existing AWS keys, for inbound authentication. Keep the IoT JSON and private keys readable only by the broker operator and runtime user. To require a session token for a key, add `"session_token": "..."` to its credential and set `AWS_SESSION_TOKEN` in the client. Use a synchronized system clock on broker and clients. Credential, certificate, and listener changes require a restart; SIGHUP does not reread `iot.json`. In a cluster, configure the same region and account on every node; use explicit protected MQTT listeners and protect the Raft state as well.

A grant is an exact, case-sensitive action and an exact local ARN, or `"*"` for every resource under that **one** action. `*` inside an ARN is literal, not a pattern. Collection requests without a modeled resource require `"resource": "*"`. For `AddThingToBillingGroup`, `RemoveThingFromBillingGroup` and `CreateThing` with `billingGroupName`, the action must be allowed on **both** the thing and billing group; a grant on the thing alone is insufficient. For a credential that also needs locally managed IoT policies, set `policy_target` to the exact local certificate or thing group ARN to which those policies are attached. Both the static grant and the attached policy must allow the request. Keep policy administration and rule creation on separate tightly scoped credentials: rules can read other MQTT topics and publish results independently of the caller's direct topic grants.

Tagging at creation needs a separate `iot:TagResource` grant. For example, a key may create any rule but attach initial tags only to `arn:aws:iot:us-east-1:123456789012:rule/temperature`. The header on `CreateTopicRule` is signed and URL-encoded (`--tags 'site=test%20lab'`). Untagged creation does not need that grant. Standalone tag calls check the ARN named in the signed request.

Billing groups are local registry records, not AWS Cost Explorer or billing exports. Create, describe, update, list and delete them through the `iot` SDK. A thing belongs to at most one billing group. To move it, remove it from the old group before adding it to the new one. `DescribeThing` returns its `billingGroupName`; `ListThingsInBillingGroup` lists the group's members. A billing group does not confer MQTT permissions.

To issue device certificates, configure the optional `"ca": {"certfile": "device-ca.pem", "keyfile": "device-ca.key"}`. Keep that signer separate from the HTTPS server keypair. `CreateKeysAndCertificate` returns the private key once over authenticated HTTPS; save the response securely. The generated private key is not part of the broker state. The endpoint runs or queues at most four certificate operations at a time; another one receives HTTP 429.

The example leaves the outbound integrations and credentials provider unset, so it makes no calls to AWS or other services. Optional service adapters in `providers` bind a fixed TLS origin and region, separate outbound credentials, explicit operations, and account grants. The local key also needs the exact provider action and `"resource": "*"`. If you point a provider or rule binding at a real service, its normal authorization, data handling, and billing apply.

For example, the following `iot.json` member lets the local account list wireless devices through one TLS fixture. The inbound key still needs `{"action":"iotwireless:ListWirelessDevices","resource":"*"}`. The fixture credential is separate from that key:

```json
"providers": {
  "wireless": {
    "origin": "https://127.0.0.1:9446",
    "region": "us-east-1",
    "ca_file": "wireless-fixture-ca.pem",
    "credentials": {"access_key_id": "FIXTUREONLY", "secret_access_key": "fixture-only-not-an-aws-key"},
    "operations": ["ListWirelessDevices"],
    "account_grants": {"123456789012": ["ListWirelessDevices"]}
  }
}
```

Use `device_advisor` and inbound `iotdeviceadvisor:` grants for Device Advisor. The upstream owns the radio network, test suites and their data; MQExtended does not create a LoRaWAN network or run AWS certification tests locally. Keep `iot.json` private: provider credentials are read from this file. Only enable write operations when the upstream credential should be allowed to change real resources.

### MQTT over WebSocket with SigV4

Add a dedicated listener to `listeners` in the broker JSON. `aws_iot_websocket` is the signed `Host` authority, including a nondefault port. The authority is separate from `endpoint_address`, which `DescribeEndpoint` continues to return for the REST endpoint.

```json
{
  "port": 9443,
  "host": "127.0.0.1",
  "protocol": "websockets",
  "certfile": "/path/to/server.pem",
  "keyfile": "/path/to/server.key",
  "aws_iot_websocket": "127.0.0.1:9443"
}
```

Point the device SDK at `wss://127.0.0.1:9443/mqtt` with the configured region and local keys. The server certificate must match the authority. The listener accepts only a direct TLS HTTP/1.1 `GET /mqtt` upgrade with the `mqtt` subprotocol and a SigV4 presigned query scoped to `iotdevicegateway`. TLS and Upgrade share a five-second deadline; `packet_buffer_size` bounds the request headers. If you configure `websockets_origin`, a supplied `Origin` must match an entry exactly. PROXY protocol, client certificate authentication, username or client ID rewriting, and mount points are not supported on this listener. Ordinary WebSocket listeners do not use AWS authentication.

In `iot.json`, bind each WSS access key to the exact ARN returned on registration of its local certificate (`arn:aws:iot:REGION:ACCOUNT:cert/CERTIFICATE_ID`) using `policy_target`, and set `"allow_wss": true`. Both are required even if you also use the credential for HTTPS. This is a local device binding, not an AWS IAM role or STS exchange. The `allow` list grants only REST operations; omit it for a WSS-only credential. Treat presigned URLs as secrets and keep them out of logs.

The certificate must be active and currently valid. The default versions of its attached policies authorize MQTT, including explicit denies. Policies on a registered thing's groups also apply when the certificate is attached to that thing and the client ID matches its name. The signing key and any MQTT username/password do not grant MQTT permissions. In the configured local region and account, grant:

| Action | Resource suffix |
| --- | --- |
| `iot:Connect` | `client/CLIENT_ID` |
| `iot:Publish` | `topic/TOPIC_NAME` (also for a last will) |
| `iot:Subscribe` | `topicfilter/TOPIC_FILTER` |
| `iot:Receive` | `topic/TOPIC_NAME` for each delivery |

`#` and `+` in a `topicfilter` ARN are literal MQTT filter characters, not policy wildcards. A subscribe grant does not grant delivery. An invalid signature, missing opt-in, or inactive certificate denies the Upgrade without falling back to other authentication. A valid Upgrade does not grant CONNECT: the broker rechecks the current certificate and policy for MQTT.

### X.509 credentials provider

Role aliases are local IoT metadata. Use the signed control-plane APIs to create, update, describe, list, and delete them. Give the control-plane key the relevant grants: `iot:CreateRoleAlias`, `iot:UpdateRoleAlias`, `iot:DescribeRoleAlias`, and `iot:DeleteRoleAlias` on the exact `arn:aws:iot:REGION:ACCOUNT:rolealias/ALIAS`, and `iot:ListRoleAliases` on `"*"`. These operations do not call AWS. An alias can exist without an outbound binding, but devices cannot use it until the operator allowlists the exact alias, IAM role ARN, and duration together. A binding for another alias does not authorize the exchange.

Creating an alias or changing its `roleArn` also requires a separate `iam:PassRole` grant on that exact IAM role ARN. A duration-only update does not pass a role. Neither the `iot:` grant nor a binding for the STS connector substitutes for this permission.

To enable the exchange, add `credentials_provider` to `iot.json`. Use a separate port with a certificate for the advertised authority and a CA file dedicated to verifying device certificates. The listener requires direct mTLS; it does not accept certificate or host forwarding, SigV4, or caller-supplied upstream destinations. Devices registered in `SNI_ONLY` mode must send the endpoint DNS name as TLS SNI; use a DNS name, not an IP address, in `endpoint_address` for these devices.

```json
"credentials_provider": {
  "bind": "127.0.0.1:9444",
  "endpoint_address": "localhost:9444",
  "certfile": "credential-server.pem",
  "keyfile": "credential-server.key",
  "client_ca_file": "device-ca.pem",
  "sts": {
    "origin": "https://127.0.0.1:9445",
    "region": "us-east-1",
    "ca_file": "sts-fixture-ca.pem",
    "credentials": {
      "access_key_id_env": "MQX_STS_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_STS_SECRET_ACCESS_KEY"
    },
    "roles": [
      {
        "role_alias": "device-role",
        "role_arn": "arn:aws:iam::111111111111:role/MqxDevice",
        "durations_seconds": [900]
      }
    ]
  }
}
```

The example points to a loopback STS fixture. Use made-up source credentials with that fixture. When operating against AWS, set the fixed HTTPS origin and signing region for the STS endpoint you intend to use. Omit `ca_file` to use system TLS roots or provide a dedicated trust bundle for that origin. Keep STS trust separate from the device CA. The source identity comes only from the named environment variables; profiles, instance metadata, and other AWS credential discovery are not used. An optional `session_token_env` enables a source session, which limits allowed durations to at most 3,600 seconds. Limit the source principal to `sts:AssumeRole` on the listed roles. Configure each AWS role to trust that source principal and attach only the permissions its devices need. The STS key is not a local IoT key. Restart to reload the source credential, trust, or allowlist.

Use `DescribeEndpoint` with `iot:CredentialProvider`, then send `GET /role-aliases/ALIAS/credentials` over TLS with the registered device certificate and private key. The certificate must be active and valid at the time of the request. Its attached policy must allow `iot:AssumeRoleWithCertificate` on the exact local role alias ARN. If you send `x-amzn-iot-thingname`, the certificate must be attached to that Thing. A deny on that Thing's group or any ancestor overrides the certificate grant; groups do not grant this operation. With no Thing header, the certificate policy must allow the request without Thing context. Denies for a single attached Thing still apply, and a certificate attached to multiple Things must name one.

The response contains only the credentials returned by STS and their expiration. It is not cached or replicated. A successful exchange creates an AWS session; deactivating the certificate prevents new exchanges but does not revoke sessions already issued. A timeout does not establish whether STS issued a session.

### MQTT connection management

Use the `iot-data` client for `GetConnection`, `DeleteConnection`, `ListSubscriptions`, and `SendDirectMessage`. Grant each `iot:` action separately on `arn:aws:iot:REGION:ACCOUNT:client/CLIENT_ID`, using the original client ID in the ARN. Let the SDK encode the ID as one URL segment. These actions target only devices authenticated as enrolled IoT certificates, including SigV4 WebSocket users mapped to an enrolled certificate. Ordinary MQTT clients, bridges, and other authentication modes are not exposed through these APIs.

`GetConnection` reports observed timestamps, MQTT Keep Alive, MQTT 5 session expiry, and the disconnect reason when known. It includes the Thing name only when the certificate and client ID identify an attached Thing. Recently disconnected clients remain visible for 30 minutes, independently of MQTT session expiry; standalone native persistence does not restore these connection records after a restart. A client ID containing `+` or `#` has a connection record but emits no [lifecycle events](aws-iot-lifecycle.md).

To request socket information, pass `includeSocketInformation=True` in boto3. Add `"include_socket_information": true` to the local `iot:GetConnection` grant for that exact client ARN. A grant without this flag permits only the default response. If the credential has a `policy_target`, its attached policy must also allow `iot:GetConnection`; use the AWS `Bool` condition `iot:IncludeSocketInformation` to restrict the permission. An omitted request parameter is evaluated as `false`. If either layer denies the request, the call returns HTTP 403 with no connection details.

Socket information comes from the accepted TCP socket of a direct TLS device connection, including a TLS WebSocket. It reports `sourceIp`, `sourcePort`, `targetIp`, and `targetPort` as observed by the broker, not addresses asserted by forwarding headers. Unknown fields are omitted. The fields belong to that connection, remain available in its recent disconnect record, and are not carried over to a new connection. MQExtended does not observe AWS VPC endpoint IDs and never returns `vpcEndpointId`.

`DeleteConnection` closes the selected connection, preserving persistent subscriptions and queued messages unless you set `cleanSession=true`. It publishes the device's Will subject to normal MQTT authorization unless you set `preventWillMessage=true`. It does not revoke the device's credentials. `ListSubscriptions` can inspect sessions that are still persistent after disconnection. Its pagination token belongs to the connection epoch; restart pagination after the client reconnects.
On listeners that permit MQTT QoS 2, the subscription list reports that value as configured. Set `max_qos` to `1` on a device listener if you need the AWS subscription QoS range.

`SendDirectMessage` sends only to the currently connected device, without a matching subscription and without routing to other subscribers, retained storage, or rules. The receiver must pass the listener's read ACL and the enrolled certificate's `iot:Receive` policy; listeners with external MQTT ACL plugins are not supported for direct delivery. Broker-control and reserved AWS MQTT topics are rejected. With no confirmation, a successful response only means a QoS 0 delivery attempt was requested. Set `confirmation=true` to send at QoS 1 and wait for a positive PUBACK on that connection. If it isn't observed within `timeout` (1–15 seconds, default 5), the API returns HTTP 504, which does not prove the device did not receive the packet. Direct messages are not queued for later connections.
A send credential is scoped to the client ARN, not a topic ARN. It can choose any non-reserved topic allowed by the receiver; the endpoint does not implement the AWS IAM `iot:Topic` condition.

### Rule connector bindings

The rule names its action and destination; only a binding in `iot.json` authorizes delivery. With no bindings, actions cannot make network requests. The HTTPS webhook matches an exact URL. Every AWS action except Lambda matches an exact configured `role_arn` as well as its destination. Lambda matches an exact function ARN. For rule delivery, `roleArn` selects a local binding; it does not trigger an STS exchange. Keep `iot.json` private and use explicit outbound `access_key_id`, `secret_access_key`, and, for temporary credentials, `session_token` limited to the bound operation and resource. No credentials from the rule, AWS profiles, or instance metadata are used. Delivery can repeat after a failure or failover.

For a local test, run an HTTPS webhook accepting `POST /events` on port 9444 and an SQS-compatible HTTPS fixture on port 9445. Add this member to `iot.json` and restart:

```json
"connectors": {
  "bindings": [
    {
      "service": "http",
      "url": "https://127.0.0.1:9444/events",
      "ca_file": "/path/to/webhook-ca.pem"
    },
    {
      "service": "sqs",
      "role_arn": "arn:aws:iam::123456789012:role/MqxRule",
      "region": "us-east-1",
      "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/demo",
      "credentials": {
        "access_key_id": "MQXSQSFIXTURE",
        "secret_access_key": "local-sqs-fixture-only-secret"
      },
      "connect_loopback": "127.0.0.1:9445",
      "ca_file": "/path/to/sqs-fixture-ca.pem"
    }
  ]
}
```

The webhook certificate needs an IP SAN for `127.0.0.1`. The SQS fixture needs a DNS SAN for `sqs.us-east-1.amazonaws.com`: `connect_loopback` overrides the socket address only, not the signed Host or TLS identity. Keep `connect_loopback` in a local test; no requests go to AWS.

The original destination-specific bindings are `s3` (`role_arn`, `region`, `bucket`, `account`; optional `key_prefix` ending in `/` and `allowed_canned_acls`), `sqs` (`role_arn`, `region`, `queue_url`, standard queues only), `sns` (`role_arn`, `region`, `topic_arn`, standard topics only), and `lambda` (`region`, `function_arn`, asynchronous invocation). `http` matches the exact `url`, including its query, without arbitrary rule headers, outbound authentication, or batching. Every binding may specify `ca_file`. AWS bindings may specify `connect_loopback` for simulated AWS services. The connectors allow at most 256 bindings, a default `timeout_ms` of 5000 (1–60000), and a default `max_payload_bytes` of 1048576 (1–16777216, subject to lower service-specific limits). Redirects are never followed.

For the actions below, use `service: "aws"` with the exact case-sensitive rule `action` name, `role_arn`, `region`, `resource`, and `credentials`. The `secondary_resource`, `log_stream`, and `endpoint` fields apply only where listed:

| Rule action | `resource` | Additional binding fields | Supported delivery |
| --- | --- | --- | --- |
| `dynamoDB` | `tableName` | — | `PutItem` (`INSERT` only), explicit string or number key attributes; JSON or binary result in one payload attribute |
| `dynamoDBv2` | `putItem.tableName` | — | `PutItem` with typed attributes from a JSON object; the object must contain the table's primary key |
| `kinesis` | `streamName` | — | `PutRecord` to the role account's stream ARN; specify `partitionKey` |
| `firehose` | `deliveryStreamName` | — | `PutRecord` with optional literal separator; no Firehose batching |
| `cloudwatchMetric` | `metricNamespace` | `secondary_resource`: `metricName` | `PutMetricData` with the action's finite numeric value, unit and optional epoch-seconds timestamp |
| `cloudwatchAlarm` | `alarmName` | — | `SetAlarmState` with the action's state and reason |
| `cloudwatchLogs` | `logGroupName` | `log_stream`: existing stream name | `PutLogEvents`; one UTF-8 message or `batchMode: true` with a JSON array of `{ "timestamp": epoch_milliseconds, "message": "..." }` |
| `stepFunctions` | `stateMachineName` | — | `StartExecution` on the role account's state machine ARN with JSON input; optional `executionNamePrefix` |
| `timestream` | `databaseName` | `secondary_resource`: `tableName`; `endpoint`: approved `ingest-cell…` hostname without `https://` | `WriteRecords` to an existing LiveAnalytics table, with typed measures from a JSON object, dimensions and optional epoch timestamp |
| `openSearch` | `endpoint`: exact public managed AWS HTTPS origin | `secondary_resource`: `index` | `PUT /{index}/_doc/{id}` for a JSON object; `type` must resolve to `_doc` and `id` must be an unreserved path segment |
| `location` | `trackerName` | — | `BatchUpdateDevicePosition` for one device, with coordinates and optional epoch timestamp |
| `iotSiteWise` | exact `propertyAlias` or `assetId` | `secondary_resource`: `propertyId` when using `assetId` | `BatchPutAssetPropertyValue` with one entry for the bound property and 1–10 typed value/timestamp samples, with optional quality |

No tables, trackers, streams, indices, or other infrastructure are provisioned by the connector. AWS may create an OpenSearch index on document insertion if the domain permits it; restrict the credential and domain's auto-creation policy if needed. For Timestream, the approved ingest hostname must be returned by AWS `DescribeEndpoints` in the configured region; discovery cannot authorize another hostname. If AWS moves the account to another ingest endpoint, update the operator binding. Endpoint discovery and writes share one delivery deadline. CloudWatch metric, single-message Logs, Timestream, and Location use the original rule processing time when no explicit timestamp is supplied, not the retry time.

The retired `iotAnalytics` and `iotEvents` actions, legacy `elasticsearch`, `influxDB`, `kafka`, and `salesforce` are not accepted as rule actions. They do not fall back to the webhook adapter. Unsupported fields and properties are rejected rather than ignored.

Give your rule administration key an explicit `iot:CreateTopicRule` grant on `"*"`. Save this payload as `rule.json`; submit it with `aws_local iot create-topic-rule --rule-name demo_bindings --topic-rule-payload file://rule.json`:

```json
{
  "sql": "SELECT * FROM 'demo/events'",
  "awsIotSqlVersion": "2016-03-23",
  "actions": [
    { "http": { "url": "https://127.0.0.1:9444/events" } },
    {
      "sqs": {
        "queueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/demo",
        "roleArn": "arn:aws:iam::123456789012:role/MqxRule"
      }
    }
  ]
}
```

Publish a JSON payload to `demo/events` to exercise both bindings. A successful publish does not mean the asynchronous actions have delivered. This example uses a fixed local webhook binding; use a [confirmed destination](aws-iot-destinations.md) to require endpoint ownership verification and activation before delivery.

The delivery worker retries a transient failure after 1, 2 and 4 seconds and drops the action when the fourth attempt fails; it drops a permanent failure at once. It logs dropped actions at most once every 10 seconds, with the number of failures since the previous report.

## Compatibility limits

Shadow storage holds up to 65,536 records, counting classic shadows, named shadows and deletion tombstones that have not expired; creating another shadow returns `ThrottlingException` until a slot is free. When a new job would exceed the local job or execution quota, the broker first reclaims jobs that have had no pending executions for at least 90 days, together with their execution history, without publishing deletion events. The broker rechecks authorization for deliveries to enrolled devices and for protected AWS IoT topics before it writes the first byte, including when a stalled socket becomes writable again.

The REST listener accepts HTTP/1.1 over TLS with header-based SigV4. Use service `iot` for control-plane calls, `iotdata` for native `iot-data` calls, and `iot-jobs-data` for Jobs device REST calls. Presigned URLs, SigV4a, request compression, and streaming SigV4 payloads are not supported on the REST listener. The body limit is 128 KiB; malformed or ambiguous URI encodings and duplicate native IoT query keys are rejected. Use SDK URI encoding for topic names, including when a topic contains slashes. If an operation times out after submission, query its state before retrying: the operation may have committed without a response.

Only implemented API operations are accepted. This is not AWS IAM or a general AWS endpoint, and registering a certificate or attaching an IoT policy here does not by itself authorize a connection to the ordinary MQTT or WebSocket listener.

With botocore 1.44.13, the native router matches the HTTP method, path, operation and signing service for **136 of 272** `iot` operations, **11 of 11** `iot-data` operations, and **4 of 5** `iot-jobs-data` operations. The unmatched Jobs Data operation is `StartCommandExecution`. These are route counts, not end-to-end compatibility percentages: a matched operation can still reject unsupported fields. The `iot` denominator includes Device Management and Device Defender. The endpoint supports billing-group membership and [JITP](aws-iot-ca.md#automatic-provisioning-jitp); it does not transfer certificate ownership across accounts or change storage encryption keys through the IoT control plane.

Operators can configure [KMS encryption for broker storage](configuration.md#customer-managed-storage-encryption) in the broker's JSON configuration, independently of these routes.

Use the [AWS IoT Core guide](https://docs.aws.amazon.com/iot/latest/developerguide/what-is-aws-iot.html) for the service boundary, the [IoT API reference](https://docs.aws.amazon.com/iot/latest/apireference/Welcome.html) for request shapes, and the [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iot.html) for action/resource pairs. The `iot` SDK also includes APIs for other products. Device Defender audits, fleet indexing, software package catalogs and OTA management are not provided by this endpoint. Nor does it manage AWS accounts, ACM certificates, VPC interfaces or DNS. A compatible operation must work with the SDK and enforce its documented local limits; a matching method or topic name alone does not establish compatibility.
