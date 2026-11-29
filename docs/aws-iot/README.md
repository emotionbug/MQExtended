# AWS IoT compatibility

MQExtended can serve selected AWS IoT control-plane and data-plane REST APIs alongside its MQTT listeners. Use this guide if you operate a broker for AWS IoT clients. The compatibility layer is off by default and uses separate listeners; enabling it does not change authentication on ordinary MQTT, WebSocket, or broker diagnostics listeners. These are local implementations of specific AWS interfaces, not an AWS-managed control plane.

## Endpoints and listeners

Set up the [AWS IoT HTTPS endpoint](endpoint.md) for signed REST calls. Use [customer-managed domains](domains.md) to activate separately installed MQTT, WSS, or HTTPS listeners under your own DNS names, and configure a dedicated listener to authenticate [MQTT over WebSocket with SigV4](websocket-sigv4.md).

## Identities and enrollment

Follow the guide to [register certificate authorities and enroll devices](certificate-authorities.md), or use [Fleet Provisioning](fleet-provisioning.md) for claim-based enrollment with an optional [certificate provider](certificate-provider.md) for fleet CSR signing. Use [custom authorizers](authorizers.md) for Lambda authentication and the [X.509 credentials provider](credentials-provider.md) to exchange a device certificate for temporary credentials.

## Authorization

Use [policies](policies.md) to authorize certificate principals and thing groups.

## Messaging and rules

Use [Rule SQL](rule-sql.md) to select messages and shape results, then configure [rule actions](rule-actions.md) to deliver them and [HTTP rule destinations](rule-destinations.md) for confirmed webhooks. Use [MQTT connection management](connections.md) to inspect or disconnect enrolled clients, list their subscriptions, or send them direct messages.

## Events and logging

Subscribe to [registry and Jobs events](events.md) or [MQTT lifecycle events](lifecycle-events.md) for MQTT notifications. Configure [CloudWatch Logs delivery](logging.md) to send broker activity to an approved log stream.

## Limits

Check the [compatibility limits](endpoint.md#compatibility-limits) before you rely on an AWS IoT API or feature.
