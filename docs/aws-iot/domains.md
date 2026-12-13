# Customer-managed domains

A domain configuration activates an operator-installed TLS listener. The AWS IoT control API does not allocate sockets, publish DNS, call ACM, or obtain certificates. Configure a dedicated socket for each domain; use DNS (or a local hosts-file entry for testing) pointing at your listener. The ordinary endpoint returned by `DescribeEndpoint` does not change.

## Install a listener

Each binding names one `configuration_name`, an exact DNS hostname, and the local ACM-shaped server certificate ARN. The ARN is an operator-assigned label for the certificate and key files; MQExtended does not resolve it through AWS. The installed leaf must be currently valid, have `serverAuth` extended key usage, and cover the hostname in its SAN. Use a certificate trusted by your clients. All nodes serving the domain need equivalent bindings and TLS material.

### HTTPS

For HTTPS with SigV4, merge this object into `iot.json`. It adds a separate socket for the IoT Data API (`iotdata`), not the control plane, credentials provider or custom authorizers. Relative paths resolve against `iot.json`.

```json
{
  "https_domains": [
    {
      "configuration_name": "data",
      "bind": "127.0.0.1:9443",
      "authority": "data.example.test:9443",
      "server_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/data-cert",
      "certfile": "data.pem",
      "keyfile": "data.key"
    }
  ]
}
```

### MQTT and WebSocket

Merge the following settings into a [dedicated WSS listener](websocket-sigv4.md) in the **broker JSON**, not `iot.json`. The hostname in `aws_iot_websocket` must match `domain_name`. Include a nondefault port in the signed authority, not in `domain_name`.

For MQTT with X.509, merge the same settings into a TCP MQTT listener with `require_certificate: true` and `aws_iot_certificate: true`. Configure the device CA and use a registered device certificate. Bootstrap certificates are not accepted on that domain.

```json
{
  "tls_version": "tlsv1.3",
  "aws_iot_domain": {
    "configuration_name": "devices",
    "domain_name": "devices.example.test",
    "server_certificate_arn": "arn:aws:acm:us-east-1:123456789012:certificate/devices-cert"
  }
}
```

The supported AWS TLS policy is `IoTSecurityPolicy_TLS13_1_3_2022_10` (TLS 1.3 only). Set `tls_version` explicitly on MQTT and WSS bindings and do not override their cipher suites. If you include `security_policy` in a local binding, it must name this profile. TLS and each application's authentication are both required. The domain ARN or ENABLED state does not grant publish, subscribe, or other device permissions.

## Activate and manage it

Send signed control requests to the original HTTPS endpoint. For the example `data` binding, use the [local CLI setup](endpoint.md#try-it-locally) and run:

```sh
aws_local iot create-domain-configuration \
  --domain-configuration-name data \
  --domain-name data.example.test \
  --server-certificate-arns arn:aws:acm:us-east-1:123456789012:certificate/data-cert \
  --service-type DATA \
  --application-protocol HTTPS \
  --authentication-type AWS_SIGV4 \
  --tls-config securityPolicy=IoTSecurityPolicy_TLS13_1_3_2022_10
aws_local iot describe-domain-configuration --domain-configuration-name data
aws_local iot list-domain-configurations --service-type DATA
aws_local iot update-domain-configuration --domain-configuration-name data \
  --domain-configuration-status DISABLED
aws_local iot delete-domain-configuration --domain-configuration-name data
```

Use `MQTT_WSS` / `AWS_SIGV4` for WSS and `SECURE_MQTT` / `AWS_X509` for raw MQTT. Create requires an exact installed binding, and Update cannot enable settings that differ from the installed listener. Unsupported service types, multiplexed/default protocols, custom authorizer settings, certificate ownership validation, OCSP, and alternate TLS profiles are rejected. The endpoint stores up to 256 domain configurations. List is sorted by configuration name and paginates with `pageSize` and `marker`.

Give the control key only the required `iot:CreateDomainConfiguration`, `iot:DescribeDomainConfiguration`, `iot:UpdateDomainConfiguration`, `iot:DeleteDomainConfiguration`, or `iot:ListDomainConfigurations` actions. List uses `"resource": "*"`; named operations use the returned ARN `arn:aws:iot:REGION:ACCOUNT:domainconfiguration/NAME/ID`. `ID` is the first 16 lowercase hex digits of SHA-256 over the UTF-8 region, account, and name, each ending with a NUL byte. This stable local ID lets you grant an exact resource before creation. Initial tags and later `TagResource`, `UntagResource`, and `ListTagsForResource` use the same domain ARN and require their own grants.

Devices must send TLS SNI for the bound hostname. HTTP and WSS must also send the configured signed authority without rewriting it. An uncreated, disabled or deleted domain refuses new TLS connections. A reserved hostname does not fall back to another IoT listener on another port. Disabling a domain is not device certificate revocation and does not terminate existing MQTT connections or disable a distinct endpoint. Ordinary Mosquitto listeners remain separate.

Changing a binding requires a broker restart. Rotate MQTT/WSS TLS files through the normal listener certificate reload; a replacement must still cover the same hostname and TLS role. Restart to reload `iot.json` HTTPS domain TLS files. No AWS requests or public DNS changes are needed for a loopback fixture.
