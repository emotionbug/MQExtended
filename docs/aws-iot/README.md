# AWS IoT compatibility

MQExtended can answer part of the AWS IoT API itself. AWS IoT SDKs, the AWS CLI and devices built for AWS IoT can then talk to your broker instead of AWS IoT Core. Things, certificates, policies, shadows, Jobs and rules are kept in the broker's own data. Nothing is sent to AWS unless you set up a connection to an AWS service yourself.

This is off by default. It uses its own listeners, and turning it on does not change how ordinary MQTT, WebSocket or diagnostics listeners check logins. It covers selected AWS interfaces, not all of AWS IoT, so check the [limits](endpoint.md#compatibility-limits) before you depend on an API.

## Where to start

Set up the [AWS IoT HTTPS endpoint](endpoint.md) first. It receives the signed API calls, and the other pages build on it.

## Pages by task

| I want to | Read |
| --- | --- |
| Receive signed AWS API calls | [AWS IoT HTTPS endpoint](endpoint.md) |
| Serve devices under my own domain names | [Customer-managed domains](domains.md) |
| Connect devices over WebSocket with SigV4 | [MQTT over WebSocket with SigV4](websocket-sigv4.md) |
| Register my CA and enroll device certificates | [Certificate authorities and device enrollment](certificate-authorities.md) |
| Enroll devices with a claim certificate | [Fleet Provisioning](fleet-provisioning.md) |
| Sign fleet CSRs with my own Lambda function | [Certificate provider for fleet CSR signing](certificate-provider.md) |
| Authenticate devices with a Lambda function | [Custom authorizers](authorizers.md) |
| Give devices temporary AWS credentials | [X.509 credentials provider](credentials-provider.md) |
| Decide what a device may do | [Policies](policies.md) |
| Select and reshape messages in a rule | [Rule SQL](rule-sql.md) |
| Send rule results to AWS services or webhooks | [Rule actions](rule-actions.md) |
| Confirm a webhook before sending to it | [HTTP rule destinations](rule-destinations.md) |
| Inspect or disconnect devices, or message one directly | [MQTT connection management](connections.md) |
| Hear about registry and Jobs changes | [Registry and Jobs events](events.md) |
| Hear when devices connect or subscribe | [MQTT lifecycle events](lifecycle-events.md) |
| Send broker logs to CloudWatch Logs | [CloudWatch Logs delivery](logging.md) |
