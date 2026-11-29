# MQTT connection management

Use this guide to inspect and disconnect enrolled MQTT devices, list their subscriptions, or send them direct messages through the AWS IoT data-plane API.

Use the `iot-data` client for `GetConnection`, `DeleteConnection`, `ListSubscriptions`, and `SendDirectMessage`. Grant each `iot:` action separately on `arn:aws:iot:REGION:ACCOUNT:client/CLIENT_ID`, using the original client ID in the ARN. Let the SDK encode the ID as one URL segment. These actions target only devices authenticated as enrolled IoT certificates, including SigV4 WebSocket users mapped to an enrolled certificate. Ordinary MQTT clients, bridges, and other authentication modes are not exposed through these APIs.

## Inspect connections

`GetConnection` reports observed timestamps, MQTT Keep Alive, MQTT 5 session expiry, and the disconnect reason when known. It includes the Thing name only when the certificate and client ID identify an attached Thing. Recently disconnected clients remain visible for 30 minutes, independently of MQTT session expiry; standalone native persistence does not restore these connection records after a restart. A client ID containing `+` or `#` has a connection record but emits no [lifecycle events](lifecycle-events.md).

To request socket information, pass `includeSocketInformation=True` in boto3. Add `"include_socket_information": true` to the local `iot:GetConnection` grant for that exact client ARN. A grant without this flag permits only the default response. If the credential has a `policy_target`, its attached policy must also allow `iot:GetConnection`; use the AWS `Bool` condition `iot:IncludeSocketInformation` to restrict the permission. An omitted request parameter is evaluated as `false`. If either layer denies the request, the call returns HTTP 403 with no connection details.

Socket information comes from the accepted TCP socket of a direct TLS device connection, including a TLS WebSocket. It reports `sourceIp`, `sourcePort`, `targetIp`, and `targetPort` as observed by the broker, not addresses asserted by forwarding headers. Unknown fields are omitted. The fields belong to that connection, remain available in its recent disconnect record, and are not carried over to a new connection. MQExtended does not observe AWS VPC endpoint IDs and never returns `vpcEndpointId`.

## Disconnect devices and list subscriptions

`DeleteConnection` closes the selected connection, preserving persistent subscriptions and queued messages unless you set `cleanSession=true`. It publishes the device's Will subject to normal MQTT authorization unless you set `preventWillMessage=true`. It does not revoke the device's credentials.

`ListSubscriptions` can inspect sessions that are still persistent after disconnection. Its pagination token belongs to the connection epoch; restart pagination after the client reconnects.
On listeners that permit MQTT QoS 2, the subscription list reports that value as configured. Set `max_qos` to `1` on a device listener if you need the AWS subscription QoS range.

## Send direct messages

`SendDirectMessage` sends only to the currently connected device, without a matching subscription and without routing to other subscribers, retained storage, or rules. The receiver must pass the listener's read ACL and the enrolled certificate's `iot:Receive` policy; listeners with external MQTT ACL plugins are not supported for direct delivery. Broker-control and reserved AWS MQTT topics are rejected. With no confirmation, a successful response only means a QoS 0 delivery attempt was requested. Set `confirmation=true` to send at QoS 1 and wait for a positive PUBACK on that connection. If it isn't observed within `timeout` (1–15 seconds, default 5), the API returns HTTP 504, which does not prove the device did not receive the packet. Direct messages are not queued for later connections.
A send credential is scoped to the client ARN, not a topic ARN. It can choose any non-reserved topic allowed by the receiver; the endpoint does not implement the AWS IAM `iot:Topic` condition.

