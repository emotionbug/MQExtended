# Use a certificate provider for fleet CSR signing

A certificate provider overrides only the [fleet provisioning MQTT](aws-iot-provisioning.md) `CreateCertificateFromCsr` operation. The signed HTTPS `CreateCertificateFromCsr`, `CreateKeysAndCertificate`, and trusted-user claim issuance continue to use the configured local CA. Keep the normal `fleet_provisioning` settings and local `ca`; certificate providers do not change bootstrap identities, template authorization, ownership-token checks or MQTT listener trust.

## Bind the function locally

Add `certificate_provider_lambda` to the file named by `aws_iot_config` on each node that accepts fleet connections:

```json
{
  "certificate_provider_lambda": {
    "origin": "https://lambda-fixture.example.test:8443",
    "ca_file": "lambda-https-ca.pem",
    "credentials": {
      "access_key_id_env": "MQX_FLEET_LAMBDA_ACCESS_KEY",
      "secret_access_key_env": "MQX_FLEET_LAMBDA_SECRET_KEY",
      "session_token_env": "MQX_FLEET_LAMBDA_SESSION_TOKEN"
    },
    "bindings": [{
      "certificate_provider_name": "factory-signer",
      "function_arn": "arn:aws:lambda:us-east-1:123456789012:function:issue-device:live",
      "issuer_ca_file": "device-issuer.pem",
      "max_validity_seconds": 31536000
    }]
  }
}
```

Use an exact operator-selected HTTPS authority. `ca_file` sets trust for that HTTPS connection; if omitted, the host trust store is used. The session token environment variable is optional; omit its field for credentials without a token. The signing key must not be an inbound IoT credential. No default credential chain, forwarding, redirect, or retry is used. Use the same bindings and trust on every fleet node. Each entry binds the exact provider name and full Lambda function ARN, including any alias or version, to one direct signing issuer. Multiple exact pairs can be approved for a planned update, but only one provider is selected at a time.

The endpoint uses [synchronous Lambda `Invoke`](https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html) (`RequestResponse`) with SigV4 and a five-second network deadline. It passes the PEM `certificateSigningRequest`, authenticated claim `principalId` (certificate fingerprint), and connected `clientId`. The response must be HTTP 200 without `X-Amz-Function-Error`, with a JSON object containing only `certificatePem`. The connector does not call any API to create a Lambda function, grant permissions, or provision AWS resources.

## Register or change the selected provider

Use `aws_local` from [the signed HTTPS endpoint guide](aws-iot-endpoint.md#try-it-locally). The provider ARN is `arn:aws:iot:REGION:ACCOUNT:certificateprovider/NAME`; its function ARN must be in the same region and account. Grant the local SDK principal the exact management actions and resource; `ListCertificateProviders` uses `*`. Initial tags also require `iot:TagResource` on the provider ARN.

```sh
aws_local iot create-certificate-provider \
  --certificate-provider-name factory-signer \
  --lambda-function-arn arn:aws:lambda:us-east-1:123456789012:function:issue-device:live \
  --account-default-for-operations CreateCertificateFromCsr
aws_local iot describe-certificate-provider --certificate-provider-name factory-signer
```

Each local region/account has at most one provider. List returns the complete zero- or one-item result with no continuation token. An optional `clientToken` makes identical creates idempotent during that provider's lifetime. Use `update-certificate-provider` to change the function ARN and `delete-certificate-provider` to restore local MQTT CSR signing. Updates and deletes take effect when committed, not after a cloud propagation delay; they do not invalidate previously issued certificates. Metadata registration does not authorize any network call by itself. If the selected provider is unbound, unavailable, or returns an invalid result, the MQTT request is rejected and the broker does not fall back to its local CA. A callback prepared against an obsolete selection cannot commit.

The broker waits at most ten seconds for a provider callback and rejects the MQTT request when the callback takes longer.

## Certificate requirements

Have the function return a single PEM TLS client leaf with the CSR's subject and public key. It must be directly signed by the certificate in `issuer_ca_file`; returning a chain or using another issuer with the same name does not count. Use the [supported device key and signature algorithms](aws-iot-ca.md#register-a-ca), digital signature key usage and client-auth extended key usage. Do not return a CA or include certificate-signing or any-purpose usage. The leaf must be valid from the broker's request time through completion, within the issuer's validity, and no longer than `max_validity_seconds` (default 365 days; valid range 1 to 315360000 seconds). Synchronize the signer and broker clocks and backdate the leaf within the issuer interval to cover the request.

The issuer pin does not add a TLS trust root. Configure the fleet MQTT listener to verify the resulting device chain before adopting the override. Only validated public certificate material enters the registry; the CSR's private key remains on the device. The returned certificate still starts in `PENDING_ACTIVATION` and must be claimed using the normal provisioning protocol.
