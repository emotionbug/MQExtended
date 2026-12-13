# X.509 credentials provider

Use the X.509 credentials provider to let enrolled devices exchange their certificates for temporary AWS credentials. Configure a dedicated mTLS listener and allowlist the STS roles devices can assume.

## Manage role aliases

Role aliases are local IoT metadata. Use the [signed control-plane APIs](endpoint.md) to create, update, describe, list, and delete them. Give the control-plane key the relevant grants: `iot:CreateRoleAlias`, `iot:UpdateRoleAlias`, `iot:DescribeRoleAlias`, and `iot:DeleteRoleAlias` on the exact `arn:aws:iot:REGION:ACCOUNT:rolealias/ALIAS`, and `iot:ListRoleAliases` on `"*"`. These operations do not call AWS. An alias can exist without an outbound binding, but devices cannot use it until the operator allowlists the exact alias, IAM role ARN, and duration together. A binding for another alias does not authorize the exchange.

Creating an alias or changing its `roleArn` also requires a separate `iam:PassRole` grant on that exact IAM role ARN. A duration-only update does not pass a role. Neither the `iot:` grant nor a binding for the STS connector substitutes for this permission.

## Configure the mTLS listener

To enable the exchange, add `credentials_provider` to `iot.json`. Use a separate port with a certificate for the advertised authority and a CA file dedicated to verifying device certificates. The listener requires direct mTLS; it does not accept certificate or host forwarding, SigV4, or caller-supplied upstream destinations. Devices registered in `SNI_ONLY` mode must send the endpoint DNS name as TLS SNI; use a DNS name, not an IP address, in `endpoint_address` for these devices.

Merge this object into the [endpoint configuration](endpoint.md#try-it-locally). Keep the existing HTTPS settings.

```json
{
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
}
```

The example points to a loopback STS fixture. Use made-up source credentials with that fixture. When operating against AWS, set the fixed HTTPS origin and signing region for the STS endpoint you intend to use. Omit `ca_file` to use system TLS roots or provide a dedicated trust bundle for that origin. Keep STS trust separate from the device CA. The source identity comes only from the named environment variables; profiles, instance metadata, and other AWS credential discovery are not used. An optional `session_token_env` enables a source session, which limits allowed durations to at most 3,600 seconds. Limit the source principal to `sts:AssumeRole` on the listed roles. Configure each AWS role to trust that source principal and attach only the permissions its devices need. The STS key is not a local IoT key. Restart to reload the source credential, trust, or allowlist.

## Request credentials

Use `DescribeEndpoint` with `iot:CredentialProvider`, then send `GET /role-aliases/ALIAS/credentials` over TLS with the registered device certificate and private key. The certificate must be active and valid at the time of the request. Its attached policy must allow `iot:AssumeRoleWithCertificate` on the exact local role alias ARN. If you send `x-amzn-iot-thingname`, the certificate must be attached to that Thing. A deny on that Thing's group or any ancestor overrides the certificate grant; groups do not grant this operation. With no Thing header, the certificate policy must allow the request without Thing context. Denies for a single attached Thing still apply, and a certificate attached to multiple Things must name one.

The response contains only the credentials returned by STS and their expiration. It is not cached or replicated. A successful exchange creates an AWS session; deactivating the certificate prevents new exchanges but does not revoke sessions already issued. A timeout does not establish whether STS issued a session.

