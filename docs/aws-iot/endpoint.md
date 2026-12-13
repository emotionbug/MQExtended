# AWS IoT HTTPS endpoint

Use this guide to try signed AWS IoT control-plane and data-plane REST requests on loopback and configure the separate HTTPS listener for your deployment.

For device listeners, enrollment, rules, and other features, start with the [AWS IoT compatibility overview](README.md).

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
printf '{"standalone":true,"aws_iot_config":"%s/iot.json"}\n' "$PWD" > broker.json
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

The loopback-only [AWS SDK smoke script](../../scripts/test-iot-sdk.py) exercises the same endpoint with signed SDK requests. It requires `boto3` and `paho-mqtt` 2.x.

## Configure it for your deployment

Use an absolute `aws_iot_config` path in the main broker JSON. Relative server `certfile`, `keyfile`, and device CA paths resolve against the IoT JSON directory. `bind` is a numeric IPv4 or bracketed IPv6 address and a nonzero port. `endpoint_address` is the signed DNS/IP authority clients use, including the port for a nondefault HTTPS port, not a URL. Its host must match the server certificate. `DescribeEndpoint` is a control-plane call; it returns this authority for `iot:Data-ATS`, `iot:Data`, `iot:Jobs`, or an omitted type. For `iot:CredentialProvider`, it returns the [separate mTLS listener's authority](credentials-provider.md) only when that listener is configured. It does not provision an endpoint.

The endpoint accepts the signed host with or without an explicit HTTPS port `443`. Nondefault ports must match. Sign the `Host` value actually sent; the broker does not rewrite it when checking the signature.

Configure [MQTT over WebSocket with SigV4](websocket-sigv4.md) on a dedicated device listener, not on this REST listener.

Use dedicated local keys, not existing AWS keys, for inbound authentication. Keep the IoT JSON and private keys readable only by the broker operator and runtime user. To require a session token for a key, add `"session_token": "..."` to its credential and set `AWS_SESSION_TOKEN` in the client. Use a synchronized system clock on broker and clients. Credential, certificate, and listener changes require a restart; SIGHUP does not reread `iot.json`. In a cluster, configure the same region and account on every node; use explicit protected MQTT listeners and protect the shared database as well.

A grant is an exact, case-sensitive action and an exact local ARN, or `"*"` for every resource under that **one** action. `*` inside an ARN is literal, not a pattern. Collection requests without a modeled resource require `"resource": "*"`. For `AddThingToBillingGroup`, `RemoveThingFromBillingGroup` and `CreateThing` with `billingGroupName`, the action must be allowed on **both** the thing and billing group; a grant on the thing alone is insufficient. For a credential that also needs locally managed IoT policies, set `policy_target` to the exact local certificate or thing group ARN to which those policies are attached. Both the static grant and the attached policy must allow the request. Keep policy administration and rule creation on separate tightly scoped credentials: rules can read other MQTT topics and publish results independently of the caller's direct topic grants.

Tagging at creation needs a separate `iot:TagResource` grant. For example, a key may create any rule but attach initial tags only to `arn:aws:iot:us-east-1:123456789012:rule/temperature`. The header on `CreateTopicRule` is signed and URL-encoded (`--tags 'site=test%20lab'`). Untagged creation does not need that grant. Standalone tag calls check the ARN named in the signed request.

Billing groups are local registry records, not AWS Cost Explorer or billing exports. Create, describe, update, list and delete them through the `iot` SDK. A thing belongs to at most one billing group. To move it, remove it from the old group before adding it to the new one. `DescribeThing` returns its `billingGroupName`; `ListThingsInBillingGroup` lists the group's members. A billing group does not confer MQTT permissions.

To issue device certificates, configure the optional `"ca": {"certfile": "device-ca.pem", "keyfile": "device-ca.key"}`. Keep that signer separate from the HTTPS server keypair. `CreateKeysAndCertificate` returns the private key once over authenticated HTTPS; save the response securely. The generated private key is not part of the broker state. The endpoint runs or queues at most four certificate operations at a time; another one receives HTTP 429.

The local example makes no outbound calls. If you enable a service adapter, [rule action](rule-actions.md) or [X.509 credentials provider](credentials-provider.md) against a real service, its permissions and charges apply.

## Forward a request to IoT Wireless

To test with a local HTTPS service on port 9446:

1. Add `{"action":"iotwireless:ListWirelessDevices","resource":"*"}` to the inbound key's `allow` array.
2. Save the service's CA as `wireless-fixture-ca.pem` beside `iot.json`. Its server certificate must cover `127.0.0.1`.
3. Merge the object below into `iot.json`. Both `operations` and `account_grants` require the full action name, including `iotwireless:`. The credentials below are for the test service, not the inbound key.

```json
{
  "providers": {
    "wireless": {
      "origin": "https://127.0.0.1:9446",
      "region": "us-east-1",
      "ca_file": "wireless-fixture-ca.pem",
      "credentials": {"access_key_id": "FIXTUREONLY", "secret_access_key": "fixture-only-not-an-aws-key"},
      "operations": ["iotwireless:ListWirelessDevices"],
      "account_grants": {"123456789012": ["iotwireless:ListWirelessDevices"]}
    }
  }
}
```

Run `mqextended --test-config -c broker.json` before restarting. With the local test service running, call `aws_local iotwireless list-wireless-devices`. Keep `iot.json` private: the broker reads outbound credentials directly from it.

For Device Advisor, use `device_advisor` and `iotdeviceadvisor:` actions instead. The upstream service owns the radio network or certification tests and their data.

## Compatibility limits

Shadow storage holds up to 65,536 records, counting classic shadows, named shadows and deletion tombstones that have not expired; creating another shadow returns `ThrottlingException` until a slot is free. When a new job would exceed the local job or execution quota, the broker first reclaims jobs that have had no pending executions for at least 90 days, together with their execution history, without publishing deletion events. The broker rechecks authorization for deliveries to enrolled devices and for protected AWS IoT topics before it writes the first byte, including when a stalled socket becomes writable again.

The REST listener accepts HTTP/1.1 over TLS with header-based SigV4. Use service `iot` for control-plane calls, `iotdata` for native `iot-data` calls, and `iot-jobs-data` for Jobs device REST calls. Presigned URLs, SigV4a, request compression, and streaming SigV4 payloads are not supported on the REST listener. The body limit is 128 KiB; malformed or ambiguous URI encodings and duplicate native IoT query keys are rejected. Use SDK URI encoding for topic names, including when a topic contains slashes. If an operation times out after submission, query its state before retrying: the operation may have committed without a response.

Only implemented API operations are accepted. This is not AWS IAM or a general AWS endpoint, and registering a certificate or attaching an IoT policy here does not by itself authorize a connection to the ordinary MQTT or WebSocket listener.

With botocore 1.44.13, the native router matches the HTTP method, path, operation and signing service for **136 of 272** `iot` operations, **11 of 11** `iot-data` operations, and **4 of 5** `iot-jobs-data` operations. The unmatched Jobs Data operation is `StartCommandExecution`. These are route counts, not end-to-end compatibility percentages: a matched operation can still reject unsupported fields. The `iot` denominator includes Device Management and Device Defender. The endpoint supports billing-group membership and [JITP](certificate-authorities.md#automatic-provisioning-jitp); it does not transfer certificate ownership across accounts or change storage encryption keys through the IoT control plane.

For standalone persistence, configure [KMS encryption](../operate/storage-encryption.md) in the broker JSON, not `iot.json`. For SQL, configure encryption on the database service.

Use the [AWS IoT Core guide](https://docs.aws.amazon.com/iot/latest/developerguide/what-is-aws-iot.html) for the service boundary, the [IoT API reference](https://docs.aws.amazon.com/iot/latest/apireference/Welcome.html) for request shapes, and the [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iot.html) for action/resource pairs. The `iot` SDK also includes APIs for other products. Device Defender audits, fleet indexing, software package catalogs and OTA management are not provided by this endpoint. Nor does it manage AWS accounts, ACM certificates, VPC interfaces or DNS. A compatible operation must work with the SDK and enforce its documented local limits; a matching method or topic name alone does not establish compatibility.
