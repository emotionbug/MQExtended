# AWS IoT compatibility

Enable these optional interfaces if your devices or SDKs use AWS IoT APIs. For a broker connecting to Amazon RDS with an IAM role, use [database authentication](../operate/cluster.md#aws) instead. For ordinary MQTT clients, see [client access](../operate/configuration.md#client-access).

## Start with the HTTPS endpoint

Follow the [local example](endpoint.md#try-it-locally) to send signed requests to MQExtended with test keys and a local CA. Use the broker's endpoint URL, not an AWS service URL. Check the [supported scope](endpoint.md#compatibility-limits) before migrating an application.

The HTTPS endpoint and device listeners are separate from ordinary MQTT and diagnostics listeners. Things, certificates, policies, shadows, Jobs and rules use the broker's configured storage. The local example needs no AWS account. Outbound integrations such as Lambda, STS and CloudWatch can contact real services if configured.

## Connect and authorize devices

| Task | Guide |
| --- | --- |
| Configure the signed API, account and region | [HTTPS endpoint](endpoint.md) |
| Choose permitted actions and resources | [Policies](policies.md) |
| Use a custom DNS name | [Customer-managed domains](domains.md) |
| Authenticate a WebSocket connection | [WebSocket with SigV4](websocket-sigv4.md) |
| Authenticate with a Lambda callback | [Custom authorizers](authorizers.md) |
| Exchange a client certificate for temporary credentials | [X.509 credentials provider](credentials-provider.md) |

## Enroll certificates

- [Certificate authorities](certificate-authorities.md) — register a CA or device, or enroll a certificate on first contact.
- [Fleet Provisioning](fleet-provisioning.md) — use a claim certificate and a provisioning template.
- [Certificate provider](certificate-provider.md) — sign fleet certificate requests with your own Lambda function.

## Route messages and operate devices

- [Rule SQL](rule-sql.md) selects data. [Rule actions](rule-actions.md) send the result to a configured destination. For webhooks, [confirm the HTTP destination](rule-destinations.md) before enabling it.
- [Connection management](connections.md) lets you inspect subscriptions, disconnect a device or send a direct message.
- [Lifecycle events](lifecycle-events.md) describe device connections and subscriptions. [Registry and Jobs events](events.md) describe changes to resources and work.
- [CloudWatch Logs delivery](logging.md) forwards selected logs to an existing stream.
