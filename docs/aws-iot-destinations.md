# AWS IoT HTTP rule destinations

MQExtended implements the AWS IoT control-plane operations `CreateTopicRuleDestination`, `GetTopicRuleDestination`, `ListTopicRuleDestinations`, `UpdateTopicRuleDestination`, `DeleteTopicRuleDestination`, and `ConfirmTopicRuleDestination` for HTTP URL destinations. Use the AWS SDK or CLI with the MQExtended HTTPS control endpoint and its **local** SigV4 credentials. No AWS account is required. VPC, Kafka/EC2, and InfluxDB destination configurations are not supported by this API.

## Operator configuration

No confirmation egress is enabled by default. Add each exact, operator-owned HTTPS confirmation URL to the dedicated IoT JSON configuration. An HTTP action still needs its own exact `http` connector URL. The confirmation URL and data URL are separate: the broker sends the challenge only to the former, and MQTT rule output only to the latter.

```json
{
  "destinations": {
    "bindings": [
      {
        "confirmation_url": "https://hooks.example.test/telemetry",
        "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "ca_file": "hooks-ca.pem"
      }
    ]
  },
  "connectors": {
    "bindings": [
      {
        "service": "http",
        "url": "https://hooks.example.test/telemetry/measurements",
        "ca_file": "/etc/mqextended/hooks-ca.pem"
      }
    ]
  }
}
```

Use the deployed HTTPS **leaf certificate's** SHA-256 fingerprint in `certificate_sha256` (64 hex digits, no colons). For example, the fingerprint is the hash of the certificate's DER bytes: `openssl x509 -in leaf.pem -outform DER | openssl dgst -sha256`. Hostname and chain validation remain mandatory; the pin is an additional check on both the confirmation and the managed data connection. The optional destination `ca_file` is relative to the IoT JSON directory and replaces the OS trust store for the confirmation connection. If omitted, the system trust store is used. For a private CA, also configure the independent HTTP connector to trust it. Configure the same bindings on all cluster members that can become the serving leader.

Confirmation URLs cannot contain user information, a query, a fragment, escaped path delimiters, or dot/empty path segments. Managed scopes cannot overlap. The data URL must be within the confirmation URL's HTTPS origin and path, at a path-segment boundary. It must carry the exact `confirmationUrl` in its rule action. An HTTP action without `confirmationUrl` cannot use a managed scope even if a direct connector binding exists. HTTP actions outside managed scopes continue to use their independent operator-approved connector bindings.

For an offline fixture, `connect_loopback` may be added to a destination binding, with a nonzero IPv4 loopback socket such as `127.0.0.1:9443`. This changes only the confirmation socket; the URL, SNI, host verification and certificate pin are not changed. Normal confirmation connections use the configured hostname's IPv4 addresses. There is no trust-all setting, ambient credential lookup, proxy, or redirect following.

## Confirmation and activation

1. Create the resource with `destinationConfiguration.httpUrlConfiguration.confirmationUrl`. The resulting `ruledestination/http/...` ARN is returned; the initial SDK status is `IN_PROGRESS`.
2. The broker sends the documented AWS-style `POST {confirmationUrl}/?confirmationToken=...`, including `x-amz-rules-engine-message-type: DestinationConfirmation`, `x-amz-rules-engine-destination-arn`, and a JSON body with `arn`, `confirmationToken`, `enableUrl`, and `messageType`. The egress deadline is five seconds and its response body is limited to 16 KiB. A successful POST alone does **not** confirm a destination.
3. From the endpoint receiver, pass the received token to the authenticated `ConfirmTopicRuleDestination` SDK operation (for example, `aws iot confirm-topic-rule-destination --confirmation-token "$token" --endpoint-url "$MQX_IOT_ENDPOINT"`, using local credentials and TLS trust). The `enableUrl` identifies the same path; an unsigned browser request is not accepted. Avoid recording the token in callback access logs, shell history, or process telemetry. The broker does not return it in any listing or resource response, or write the plaintext into committed state or commands.
4. Confirmation consumes the token once and changes status to `DISABLED`. Set status to `ENABLED` with `UpdateTopicRuleDestination` before dispatch starts. `DISABLED` stops dispatch and may be set back to `ENABLED` for the same confirmed operator binding. Set status to `IN_PROGRESS` to revoke the previous activation and issue a new challenge; changing a pin, CA, or fixture address requires this fresh confirmation. Changing the URL requires creating another destination.

A challenge expires after five minutes. A committed challenge whose POST has not completed appears as `IN_PROGRESS` with a reason. If it expires without confirmation, reads report `ERROR`, and a delivery acknowledgement that arrives later changes neither the status nor the last-updated time. Re-issue with `UpdateTopicRuleDestination` set to `IN_PROGRESS`; the plaintext is never retained for automatic replay. Create and re-challenge commit before egress. A failed or interrupted POST does not delete the destination. The listener stores only the token digest and resolves the signed confirmation to the exact local resource before the broker rechecks policy at the committed index. Create/list require their explicit action grants; get, update, delete, and confirm also accept exact local destination ARN grants.

Only a serving broker leader can emit a challenge or an outbox delivery. Disable, re-challenge and delete invalidate queued managed actions, including after a later re-enable or re-create. The worker rechecks the current committed generation and leader lease after the TLS handshake, immediately before handing the HTTP request to the transport. A request already admitted at that boundary may be in flight and cannot be recalled. This is not an exactly-once delivery guarantee.

References: [AWS HTTP action destinations](https://docs.aws.amazon.com/iot/latest/developerguide/http-action-destination.html) and [AWS IoT service authorization](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiot.html).
