# AWS IoT custom authorizers

Custom authorizers are off by default. They are separate from enrolled mTLS MQTT, SigV4 WebSocket, and ordinary MQTT listeners. Registering an authorizer does not call Lambda or change any listener. The broker never treats a refused custom-authorizer request as a password-file, certificate, anonymous, or SigV4 request.

## Bind an authorizer to Lambda

In your [IoT endpoint JSON](aws-iot-endpoint.md), add `authorizer_lambda`:

```json
{
  "authorizer_lambda": {
    "origin": "https://localhost:9447",
    "region": "us-east-1",
    "ca_file": "local-lambda-ca.pem",
    "credentials": {
      "access_key_id_env": "MQX_LAMBDA_ROLE_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_LAMBDA_ROLE_SECRET_ACCESS_KEY",
      "session_token_env": "MQX_LAMBDA_ROLE_SESSION_TOKEN"
    },
    "bindings": [
      {
        "authorizer_name": "device-tokens",
        "function_arn": "arn:aws:lambda:us-east-1:123456789012:function:Example:live"
      }
    ],
    "allow_http_publish": false
  }
}
```

`origin` is one verified HTTPS authority, not a URL template. With `ca_file` the client trusts only that configured CA file; its path is relative to the IoT JSON. Otherwise the client uses the system TLS trust store. Function name and qualifier come from the exact operator binding, not from request input. Both the authorizer name and its stored function ARN must match the binding. The broker sends synchronous Lambda `Invoke` requests signed for the configured `lambda` SigV4 scope. It does not use an AWS credential chain, follow redirects, provision Lambda permissions, or assume a caller-selected role.

Use credentials issued to a dedicated role scoped to `lambda:InvokeFunction` on the exact qualified ARN or ARNs in `bindings`. Do not use an inbound IoT signing key here. Omit `session_token_env` only when the operator intentionally uses a dedicated long-term key. The broker reads the named variables at startup; restart it to replace expired role credentials. Use the same bindings, TLS trust, and role permission scope on all nodes. The shipped tests use real TLS and a signed Invoke exchange on loopback, with synthetic credentials and no AWS calls. If you point the origin at AWS, normal invocation, data handling, and billing apply.

## Manage the authorizer with the AWS CLI or SDK

Use the local SigV4 endpoint as described in [the endpoint guide](aws-iot-endpoint.md). Grant each needed `iot:` control action. The per-authorizer resource is `arn:aws:iot:REGION:ACCOUNT:authorizer/NAME`, including for `SetDefaultAuthorizer`. Use an account-wide grant for `ListAuthorizers`, `DescribeDefaultAuthorizer` and `ClearDefaultAuthorizer`. Initial tags also require `iot:TagResource`. Clear the default before deleting or deactivating it. Signing is on unless you explicitly set `signingDisabled` when creating the authorizer; it cannot be changed by an update.

```sh
jq -n --rawfile signing device-token-public.pem '{signing:$signing}' > public-keys.json
aws_local iot create-authorizer --authorizer-name device-tokens \
  --authorizer-function-arn arn:aws:lambda:us-east-1:123456789012:function:Example:live \
  --status ACTIVE --token-key-name device-token \
  --token-signing-public-keys file://public-keys.json
aws_local iot set-default-authorizer --authorizer-name device-tokens
```

Use an RSA SPKI `PUBLIC KEY` PEM (2048–4096 bits); the broker accepts up to two named keys for rotation. Compute the signature over the token's exact bytes using RSA PKCS#1 v1.5 and SHA-256, then base64-encode it. Keep the signing private key out of the broker configuration. Test a callback with `aws_local iot test-invoke-authorizer --authorizer-name device-tokens --token ... --token-signature ...`; the SDK also accepts HTTP, MQTT, and TLS context. Treat test payloads and shell history as credentials. `TestInvokeAuthorizer` sends the explicit test context from the API body, checks the same binding and token verification as device ingress, and returns AWS-style policy document strings without committing the test data to Raft.

## Connect devices

Set `aws_iot_authorizer` on a dedicated `mqtt` or `websockets` TCP listener with a cert/key pair. Its value is the TLS DNS authority, including the port for a nondefault port (for example `localhost:9448` on loopback). It cannot be combined with PROXY, mTLS, `aws_iot_websocket`, a domain binding, client ID rewriting, or a mount point. Use SNI for the configured DNS hostname on both transports. AWS uses port 443 for raw custom-auth MQTT; MQExtended permits an explicit dedicated port.

- **MQTT over TLS:** negotiate ALPN `mqtt`. Set username to `username?x-amz-customauthorizer-name=NAME&device-token=TOKEN&x-amz-customauthorizer-signature=SIGNATURE`. Percent-encode each value before adding it to the query. Omit the name to use the configured default. The event preserves the username before `?`, actual client ID supplied on the wire, the base64 wire password if present, the selected token, and the TLS SNI name. For a signing-disabled authorizer the token/signature may be omitted; authentication still requires an authenticated Lambda response and matching IoT policy.
- **MQTT over WSS:** use `GET /mqtt`, the configured `Host`, and WebSocket subprotocol `mqtt`. Pass credentials in Upgrade headers or query, or in MQTT CONNECT with ALPN `mqtt`. Do not mix credential sources. The broker checks token and policy before accepting MQTT CONNECT, including when credentials arrived at Upgrade. It forwards only relevant transport fields and explicitly selected authorizer parameters, not browser cookies, a WebSocket key, or a SigV4 credential.
- **HTTPS Publish:** opt in separately with `allow_http_publish: true`. Send a TLS `POST /topics/TOPIC` to the IoT HTTPS endpoint with the authorizer name, token and signature in headers or query. Percent-encode query values; browser clients can also send a percent-encoded signature in the header. Any AWS authentication fields keep the request on the signed path; malformed or rejected SigV4 does not try an authorizer. The custom branch never authorizes control, retained-message, Jobs, or shadow REST APIs. When `enableCachingForHttp` is set, identical credential contexts on the same persistent TLS connection reuse one policy until its deadline; topic authorization runs on every request.

## Callback policy and lifetime

The callback must return `isAuthenticated: true`, an alphanumeric `principalId`, and one to ten executable IoT policy documents (each at most 2,048 characters). Return `refreshAfterInSeconds` in AWS's 300–86,400-second range; `disconnectAfterInSeconds` has the same range and defaults to 86,400. The broker closes MQTT at the earlier deadline rather than retaining the token and password to call Lambda again. Reconnect to obtain a fresh decision. An authorizer update or removal invalidates its previous policies even before the deadline. Callback denial, timeout, bad signatures, unavailable bindings and unsupported policies fail closed.

Only evaluated IoT `Connect`, `Publish`, `Subscribe`, and `Receive` permissions can grant device actions, with a matching `Deny` taking precedence across documents. Custom authentication does not establish a registered thing or certificate identity. An MQTT principal cannot read another principal's persistent session even if a different callback leases the same client ID. The replicated state retains bounded, expiring policy snapshots bound to an exact client and lease; it does not retain CONNECT credentials, test input, Lambda signing keys, or the original callback body.
