# KMS-signed CONNECT

Use `mqext_kms.so` to let a client with AWS IAM permission to sign with an asymmetric KMS key log in to **your MQExtended broker**. It does not use AWS IoT Core or validate AWS access keys; for the separate AWS IoT-compatible endpoint, see [AWS IoT endpoint configuration](../aws-iot/endpoint.md). The plugin verifies signatures locally with pinned public keys and makes no AWS calls.

## Configure the listener

Use the full build; the lite build omits `mqext_kms.so`. This signs a **client login**, not a [database connection](../operate/cluster.md#aws) or [local storage key](../operate/storage-encryption.md). Merge this TLS listener configuration with your storage settings:

```json
{
  "per_listener_settings": true,
  "listeners": [
    {
      "port": 8883,
      "protocol": "mqtt",
      "certfile": "/etc/mqextended/tls/server.pem",
      "keyfile": "/etc/mqextended/tls/server-key.pem",
      "listener_allow_anonymous": false,
      "allow_zero_length_clientid": false,
      "acl_file": "/etc/mqextended/clients.acl",
      "plugins": [
        {
          "path": "mqext_kms.so",
          "options": {
            "audience": "mqtt.example.com",
            "public_key_sensor": "/etc/mqextended/keys/sensor.pem"
          }
        }
      ]
    }
  ]
}
```

The library name selects built-in code; you don't install a `.so`. The broker requires TLS on the MQTT or WebSocket listener itself, the native `acl_file` setting, and an explicit client ID in CONNECT. The listener cannot allow anonymous access or use `use_username_as_clientid`, `use_identity_as_username`, `use_subject_as_username`, `password_file` or another authentication plugin. You can require a TLS client certificate without using it as the MQTT username. The plugin object's `deny_special_chars` option does not apply.

Use a separate asymmetric RSA `SIGN_VERIFY` KMS key per MQTT principal. Pin one `-----BEGIN PUBLIC KEY-----` PEM file per username, using the SubjectPublicKeyInfo returned by KMS `GetPublicKey` (base64-encoded DER in AWS CLI output). Protect the pin files from changes by untrusted users. Anyone who can call KMS `Sign` with a pinned key and `RSASSA_PKCS1_V1_5_SHA_256` can log in as its configured username. Configure a different audience for deployments that must not accept each other's tokens.

## Token format

On every CONNECT, send the case-sensitive username unchanged and a compact JWS as the MQTT password. The protected header contains only `alg: RS256` and `typ: JWT`. The payload contains only:

- `aud`: the exact configured audience, a nonempty printable ASCII string of at most 255 bytes.
- `sub`: the exact MQTT username, matching `[A-Za-z0-9_-]{1,64}`.
- `client_id`: the actual MQTT client ID, in the form `<username>.<suffix>` with suffix matching `[A-Za-z0-9_-]{1,128}`.
- `iat` and `exp`: integer Unix seconds, with `1 <= exp - iat <= 60`. The broker allows `iat` up to five seconds in the future and refuses the token at `exp`. Keep broker and signer clocks synchronized.

## Security limits

Use TLS with server certificate and hostname verification. The token is replayable for that username and client ID until it expires, so don't log it or pass it over plaintext connections. Expiry only limits login: it does not end an established connection. SIGHUP and automatic ACL reload update authorization without checking an already accepted token again. Restart to change the audience or to replace or revoke pins; disabling KMS signing alone doesn't invalidate already issued tokens or disconnect existing MQTT clients.

The native ACL determines publish and delivery permissions, including checks for wills and retained messages. For example, `pattern readwrite sensors/%u/#` confines traffic to the authenticated user's topic subtree. A successful SUBACK does not grant delivery. MQTT client IDs and sessions are shared across listeners and cluster nodes: do not mix untrusted identity domains in the same broker or cluster. In particular, a non-KMS listener that accepts arbitrary IDs can claim a KMS client's session.

