# Rule actions

Use this guide to configure and test outbound rule delivery. A rule names its action and destination, but it delivers only through an operator binding in `iot.json`.

## Supported bindings

With no bindings, actions cannot make network requests. The HTTPS webhook matches an exact URL. Every AWS action except Lambda matches an exact configured `role_arn` as well as its destination. Lambda matches an exact function ARN. For rule delivery, `roleArn` selects a local binding; it does not trigger an STS exchange. Keep `iot.json` private and use explicit outbound `access_key_id`, `secret_access_key`, and, for temporary credentials, `session_token` limited to the bound operation and resource. No credentials from the rule, AWS profiles, or instance metadata are used.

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

## Test bindings locally

Use `aws_local` from the [loopback HTTPS example](endpoint.md#try-it-locally) to submit the test rule.

For a local test, run an HTTPS webhook accepting `POST /events` on port 9444 and an SQS-compatible HTTPS fixture on port 9445. Merge this object into `iot.json` and restart:

```json
{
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
}
```

The webhook certificate needs an IP SAN for `127.0.0.1`. The SQS fixture needs a DNS SAN for `sqs.us-east-1.amazonaws.com`: `connect_loopback` overrides the socket address only, not the signed Host or TLS identity. Keep `connect_loopback` in a local test; no requests go to AWS.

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

Publish a JSON payload to `demo/events` to exercise both bindings. A successful publish does not mean the asynchronous actions have delivered. This example uses a fixed local webhook binding; use a [confirmed destination](rule-destinations.md) to require endpoint ownership verification and activation before delivery.

## Delivery retries

Delivery can repeat after a failure or failover.

The delivery worker retries a transient failure after 1, 2 and 4 seconds and drops the action when the fourth attempt fails; it drops a permanent failure at once. It logs dropped actions at most once every 10 seconds, with the number of failures since the previous report.

