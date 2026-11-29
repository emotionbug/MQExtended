# MQTT over WebSocket with SigV4

Use this guide to connect AWS IoT devices over secure WebSocket with SigV4 and authorize their MQTT operations with local certificate policies.

## Configure a device listener

Add a dedicated listener to `listeners` in the broker JSON. `aws_iot_websocket` is the signed `Host` authority, including a nondefault port. The authority is separate from `endpoint_address`, which `DescribeEndpoint` continues to return for the REST endpoint.

```json
{
  "port": 9443,
  "host": "127.0.0.1",
  "protocol": "websockets",
  "certfile": "/path/to/server.pem",
  "keyfile": "/path/to/server.key",
  "aws_iot_websocket": "127.0.0.1:9443"
}
```

Point the device SDK at `wss://127.0.0.1:9443/mqtt` with the configured region and local keys. The server certificate must match the authority. The listener accepts only a direct TLS HTTP/1.1 `GET /mqtt` upgrade with the `mqtt` subprotocol and a SigV4 presigned query scoped to `iotdevicegateway`. TLS and Upgrade share a five-second deadline; `packet_buffer_size` bounds the request headers. If you configure `websockets_origin`, a supplied `Origin` must match an entry exactly. PROXY protocol, client certificate authentication, username or client ID rewriting, and mount points are not supported on this listener. Ordinary WebSocket listeners do not use AWS authentication.

## Authorize enrolled devices

In `iot.json`, bind each WSS access key to the exact ARN returned on registration of its local certificate (`arn:aws:iot:REGION:ACCOUNT:cert/CERTIFICATE_ID`) using `policy_target`, and set `"allow_wss": true`. Both are required even if you also use the credential for HTTPS. This is a local device binding, not an AWS IAM role or STS exchange. The `allow` list grants only REST operations; omit it for a WSS-only credential. Treat presigned URLs as secrets and keep them out of logs.

The certificate must be active and currently valid. The default versions of its attached policies authorize MQTT, including explicit denies. Policies on a registered thing's groups also apply when the certificate is attached to that thing and the client ID matches its name. The signing key and any MQTT username/password do not grant MQTT permissions. In the configured local region and account, grant:

| Action | Resource suffix |
| --- | --- |
| `iot:Connect` | `client/CLIENT_ID` |
| `iot:Publish` | `topic/TOPIC_NAME` (also for a last will) |
| `iot:Subscribe` | `topicfilter/TOPIC_FILTER` |
| `iot:Receive` | `topic/TOPIC_NAME` for each delivery |

`#` and `+` in a `topicfilter` ARN are literal MQTT filter characters, not policy wildcards. A subscribe grant does not grant delivery. An invalid signature, missing opt-in, or inactive certificate denies the Upgrade without falling back to other authentication. A valid Upgrade does not grant CONNECT: the broker rechecks the current certificate and policy for MQTT.

