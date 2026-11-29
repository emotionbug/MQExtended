# CloudWatch Logs delivery

Use the AWS SDK `iot` client with the configured MQExtended HTTPS endpoint, region, local SigV4 credentials, and certificate trust. The endpoint implements `GetV2LoggingOptions`, `SetV2LoggingOptions`, `ListV2LoggingLevels`, `SetV2LoggingLevel`, and `DeleteV2LoggingLevel`. Grant each needed `iot:` action on `*`; AWS does not support a resource ARN for these five operations. Setting `roleArn` also requires `iam:PassRole` on that exact local role ARN in the operator credential's `allow` list. An attached IoT policy, when configured, must permit the IoT action as well. The static PassRole grant is independent of the attached IoT policy.

## Fixed CloudWatch Logs binding

V2 logging is opt-in. In the `aws_iot_config` JSON file, set `connectors.logging` to a role and log group that select exactly one existing `cloudwatchLogs` connector. For example, the following excerpt shows the required relationship (add the connector's `credentials` as described in [Rule actions](rule-actions.md#supported-bindings)):

```json
{
  "connectors": {
    "logging": {
      "role_arn": "arn:aws:iam::123456789012:role/IoTLogging",
      "log_group_name": "AWSIotLogsV2"
    },
    "bindings": [{
      "service": "aws",
      "action": "cloudwatchLogs",
      "region": "us-east-1",
      "role_arn": "arn:aws:iam::123456789012:role/IoTLogging",
      "resource": "AWSIotLogsV2",
      "log_stream": "message-broker"
    }]
  }
}
```

Use the same binding and scope on every replica. The group and stream must already exist, and the configured connector credentials must be authorized for `logs:PutLogEvents` on that stream. The connector uses those credentials directly; MQExtended does not assume a new role on behalf of an SDK caller, create resources, or discover cloud credentials. Requests cannot choose a different role, stream or destination. Operations that require the binding return `ServiceUnavailableException` (HTTP 503) if it is missing or the endpoint is not on the serving leader. Retry on the serving leader. Reads, removal of overrides and a `{"disableAllLogs":true}`-only update work without a local binding on any serving cluster node.

After enabling the binding, call `SetV2LoggingOptions` with its `roleArn` and a `defaultLogLevel`. Change individual options using partial updates; if the binding changes, supply its role again to approve the new binding. `GetV2LoggingOptions` and `ListV2LoggingLevels` return `NotConfiguredException` before setup. The list includes a `DEFAULT` entry and supports `targetType`, `maxResults` (1–250) and `nextToken`; change the default through `SetV2LoggingOptions`, not the resource-specific mutations. `eventConfigurations` and `verbose=true` are rejected. V1 logging is not implemented.

## Effective levels and delivery

`disableAllLogs` overrides all levels. Otherwise, matching `THING_GROUP`, `CLIENT_ID`, `SOURCE_IP`, and `PRINCIPAL_ID` rules override the default. Source IPs must be individual IPv4 or IPv6 addresses; an IPv4 address and its IPv4-mapped IPv6 form match the same peer. `PRINCIPAL_ID` matches the registered device certificate ID. Thing groups use the verified certificate's exclusive or client-ID-matching thing association. The nearest configured group wins within each hierarchy; when multiple resource rules match, the most verbose of them wins (`DEBUG`, `INFO`, `WARN`, `ERROR`, then `DISABLED`). A matched `DISABLED` can suppress a more verbose default.

Records cover the supported committed MQTT operations on registered certificate sessions: connection and disconnect, denied connection authorization, subscribe success or denial, successful unsubscribe changes, and inbound publish success, authorization denial or quota pressure. They include the event name, level, status, time and the applicable client, certificate and source IP metadata. MQTT payloads, topics and filters, credential and policy data, and arbitrary error messages are not included. `DEBUG` admits all currently implemented records; other AWS IoT event families and debug-only records are not emitted.

The broker sends signed `PutLogEvents` through the existing bounded external-action outbox. In a cluster only the serving leader sends; if the fixed binding changes or logging is disabled before delivery, old records are fenced. Logging may use up to 512 pending actions and 4 MiB of queued payload in the shared outbox; a record that would exceed that share is dropped rather than stalling MQTT. The worker retries transient failures a bounded number of times and reports failed delivery without copying provider bodies. A crash after provider acceptance but before the replicated acknowledgement can repeat a record. SDK success acknowledges the configuration, not delivery to CloudWatch.
