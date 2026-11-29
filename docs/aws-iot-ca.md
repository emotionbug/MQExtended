# Register a certificate authority for AWS IoT clients

MQExtended's [signed IoT HTTPS endpoint](aws-iot-endpoint.md) stores CA and client certificate registrations in its configured region and account. These are local records, not AWS-issued certificates or changes to an AWS account. A certificate ID is the lowercase SHA-256 fingerprint of its X.509 DER; CA ARNs use `cacert/ID`, and client certificate ARNs use `cert/ID`.

Registration is **not** TLS trust. An operator must separately configure the MQTT listener (`aws_iot_certificate`, `require_certificate`, and `cafile`) or the mTLS credentials endpoint to trust the device's chain. The broker then checks that the authenticated leaf is enrolled, `ACTIVE`, and currently valid, and uses the device's attached policies to authorize MQTT. A CA registration cannot act as a device principal or change any trust bundle. The optional `ca` keypair for local CSR/key-pair issuance is also separate: the API never accepts a CA private key.

## Register a CA

These examples use `aws_local` from the [loopback HTTPS example](aws-iot-endpoint.md#try-it-locally); keep the explicit local endpoint override and HTTPS verification. Extend the local credential's exact action grants as needed. `GetRegistrationCode`, `DeleteRegistrationCode`, `RegisterCACertificate`, `RegisterCertificate`, `ListCACertificates`, and `ListCertificatesByCA` use resource `*`; `DescribeCACertificate`, `UpdateCACertificate`, and `DeleteCACertificate` target the exact CA ARN. Supplying tags at registration also requires `iot:TagResource` permission. Use a synchronized server clock.

Choose one mode:

- **`SNI_ONLY`** registers a CA without proving possession of its signing key. Do not send `verificationCertificate`. Client certificates registered with this CA inherit `SNI_ONLY`, as do client certificates registered without a CA. Use a DNS endpoint name so clients send TLS SNI. The MQTT listener rejects those certificates without SNI from its own TLS session; if an IoT TLS domain is configured, the client must match that domain. The mTLS credentials endpoint requires the advertised DNS authority as SNI. A forwarded header does not count.
- **`DEFAULT`** (the default) requires a current verification certificate directly signed by the registering CA. Its subject must contain exactly one Common Name, set to the local registration code. The code is stable until `DeleteRegistrationCode`; deleting it invalidates proofs based on that code, but does not change existing registrations. Generate and sign the proof where you keep the CA key. Submit only the public CA and verification certificates.

For `SNI_ONLY`:

```sh
ca_id=$(aws_local iot register-ca-certificate --ca-certificate file://device-ca.pem \
  --certificate-mode SNI_ONLY --set-as-active --query certificateId --output text)
```

For `DEFAULT`, with access to the operator's CA key and a private working directory:

```sh
umask 077
code=$(aws_local iot get-registration-code --query registrationCode --output text)
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$code" \
  -keyout verify.key -out verify.csr
openssl x509 -req -in verify.csr -CA device-ca.pem -CAkey device-ca.key \
  -CAcreateserial -days 1 -sha256 -out verify.pem
ca_id=$(aws_local iot register-ca-certificate --ca-certificate file://device-ca.pem \
  --verification-certificate file://verify.pem --set-as-active --query certificateId --output text)
```

The CA must be within its validity interval, explicitly marked as a CA, and have `keyCertSign` if it declares key usage. Registered issuer and device keys must be RSA (at least 2048 bits) or NIST P-256, P-384, or P-521. Use SHA-256, SHA-384, or SHA-512 certificate signatures. Provide one PEM certificate per field. A verification certificate may be short lived and need not include a TLS client EKU. The endpoint accepts an intermediate as the registered issuer when it directly signs the device or proof certificate; TLS listeners still verify their own operator-trusted chain.

## Register and manage clients

The CA defaults to `INACTIVE` unless activated. When it is active, register a client whose certificate is directly signed by it:

```sh
aws_local iot register-certificate --certificate-pem file://sensor.pem \
  --ca-certificate-pem file://device-ca.pem --status ACTIVE
aws_local iot list-certificates-by-ca --ca-certificate-id "$ca_id"
aws_local iot describe-ca-certificate --certificate-id "$ca_id"
```

Without `--ca-certificate-pem`, the registry discovers the issuer by its subject and validates the leaf against candidate registered CA keys. Supply the exact issuer PEM when more than one registered CA can verify the leaf. The supplied hint cannot introduce an unregistered CA or bypass chain, time, key usage, or status checks.

Deactivating a CA prevents new client registrations through it; it does not deactivate or revoke clients already enrolled. For a compromised CA, revoke the affected client certificates and remove its trust from the operator's TLS bundle as applicable. A CA can only be deleted when inactive and after its associated client records have been deleted. `TagResource`, `UntagResource`, and `ListTagsForResource` work on exact local CA and client ARNs. Tags do not confer authority or change certificate identity.

The registry holds up to 1,024 CA certificates and 65,536 device certificate records, and the registered device certificate PEMs share a 128 MiB budget. Deleting a revoked certificate leaves a revocation record that blocks registering the same certificate again until that certificate's own expiry; these records do not count against the device certificate quota.

## Just-in-time enrollment

Just-in-time registration (JITR) and provisioning (JITP) are off by default. On every broker node serving the enrollment listener, pin one dedicated device CA by its lowercase SHA-256 DER fingerprint. `cafile` must contain exactly that certificate; an intermediate is supported only when it directly signs the leaf and is explicitly installed as the trust anchor. Use a TCP listener with `aws_iot_certificate`, `require_certificate`, client certificate date checks, and a server certificate covering the exact DNS SNI. For example, add this listener to `listeners`:

```json
{
  "host": "127.0.0.1",
  "port": 8883,
  "certfile": "server.pem",
  "keyfile": "server.key",
  "cafile": "device-ca.pem",
  "require_certificate": true,
  "aws_iot_certificate": true,
  "aws_iot_jitr": {
    "sni": "localhost",
    "ca_certificate_id": "<64 lowercase hexadecimal characters>"
  }
}
```

If you bind an [AWS IoT domain](aws-iot-domains.md), its DNS name must be the same and its configuration must be enabled. Restart to change the local listener binding. Ordinary MQTT listeners, WebSocket, the credentials-provider HTTPS endpoint, PROXY identity, and fleet claim listeners cannot enroll certificates on first contact.

Separately activate the **same** CA in the local account and region and explicitly opt it in:

```sh
aws_local iot update-ca-certificate --certificate-id "$ca_id" \
  --new-status ACTIVE --new-auto-registration-status ENABLE
```

You can also supply `--allow-auto-registration` at CA registration. An omitted flag means `DISABLE`. Use `--new-auto-registration-status DISABLE` to pause new enrollments without removing the template association or disabling enrolled devices. CA modes retain the proof requirements above; the listener requires its exact SNI in **both** modes. Send the leaf alone or with the exact pinned issuer. The full TLS handshake must verify device key possession and trust, and the leaf must be valid and signed directly by that exact registered issuer.

### Manual registration (JITR)

The first verified connection of an unknown eligible device commits a `PENDING_ACTIVATION` record, then closes without starting an MQTT session. A committed new registration emits one non-retained QoS 1 JSON event on `$aws/events/certificates/registered/<caCertificateId>` with `certificateId`, `caCertificateId`, `certificateStatus`, `awsAccountId`, `timestamp` (Unix milliseconds), and `certificateRegistrationTimestamp` (the same value as a string). Reconnects using a pending certificate do not emit new events. Use `ListCertificatesByCA` to recover records if you were not subscribed. This event is independent of the [registry event configuration](aws-iot-events.md). Only enrolled clients with `iot:Subscribe` and `iot:Receive` for the filter and topic can receive it, and MQTT clients and HTTPS Publish cannot inject it. Rules can use the event fields but there is no MQTT client ID yet.

Review the presented certificate and apply only the policies you intend to grant. For example:

```sh
aws_local iot attach-policy --policy-name device-connect \
  --target "arn:aws:iot:$AWS_REGION:$ACCOUNT:cert/$certificate_id"
aws_local iot update-certificate --certificate-id "$certificate_id" --new-status ACTIVE
```

Then reconnect over mTLS. An attached policy alone does not activate the certificate, and an active certificate still needs a policy permitting `iot:Connect` for its MQTT client ID. Deny unwanted registrations by revoking them; deletion of a non-revoked record does not permanently block the same certificate from returning.

Each CA can have 64 pending JITR records. A departing pending record frees a slot. For either enrollment mode, a candidate leaf can be at most 4 KiB of DER; new attempts are throttled per listener (at most one every 100 ms) and each node allows up to four in flight. Retry failed connections with backoff.

### Automatic provisioning (JITP)

Configure exact local roles in `fleet_provisioning.roles` as described in [provisioning scope](aws-iot-provisioning.md#configure-trust-and-scope). JITP needs only the public CA in the listener trust bundle; it does not use a signing key on the broker. Create the allowed policy, type, and groups before enrollment. If a device joins a group, the role must allow that group, its ancestors, and any IoT policy already attached to them.

Save a template like this as `jitp.json`; in this example the device's Common Name must already begin with the role's allowed prefix:

```json
{
  "Parameters": {
    "AWS::IoT::Certificate::CommonName": { "Type": "String" },
    "AWS::IoT::Certificate::Id": { "Type": "String" }
  },
  "Resources": {
    "thing": {
      "Type": "AWS::IoT::Thing",
      "Properties": { "ThingName": { "Ref": "AWS::IoT::Certificate::CommonName" } }
    },
    "certificate": {
      "Type": "AWS::IoT::Certificate",
      "Properties": { "CertificateId": { "Ref": "AWS::IoT::Certificate::Id" }, "Status": "ACTIVE" }
    },
    "policy": {
      "Type": "AWS::IoT::Policy",
      "Properties": { "PolicyName": "factory-connect" }
    }
  }
}
```

Use an enabled named `JITP` template, not a fleet template. Creating the template and assigning it to the CA each require `iam:PassRole` on the exact configured role ARN:

```sh
aws_local iot create-provisioning-template --template-name factory-jitp --type JITP --enabled \
  --provisioning-role-arn arn:aws:iam::123456789012:role/local-enrollment \
  --template-body file://jitp.json
aws_local iot update-ca-certificate --certificate-id "$ca_id" \
  --new-auto-registration-status ENABLE --registration-config templateName=factory-jitp
```

Alternatively, pass `--registration-config file://jitp-config.json` on CA register or update, with `roleArn` and `templateBody` (the JSON template serialized as a string), and no `templateName`. `DescribeCACertificate` returns the configured `registrationConfig`; `ListCACertificates --template-name` lists associations to named templates. `--remove-auto-registration` removes the association and disables automatic registration. Re-enable it separately to use manual JITR.

JITP uses the supported [template resources and expressions](aws-iot-provisioning.md#supported-template-features-and-limits), except `DeviceConfiguration`, defaults for certificate parameters, and inactive certificates. Declare the certificate ID and any required `AWS::IoT::Certificate::` subject fields: `Country`, `Organization`, `OrganizationalUnit`, `DistinguishedNameQualifier`, `StateName`, `CommonName`, and `SerialNumber` (the subject attribute, not the X.509 certificate serial). Every declared field must have one unambiguous value in the verified leaf. `Id` is the SHA-256 DER fingerprint.

The broker checks the current registration, local role, and enabled default template version at enrollment. It commits the new thing, active certificate, thing membership, and policy attachments together or commits none of them. It never modifies an existing thing or falls back to manual enrollment if the configured template fails. The enrollment attempt closes without opening an MQTT session or emitting the manual pending-registration event. Reconnect over mTLS using the enrolled certificate; ordinary certificate and IoT policy checks authorize MQTT.

Cross-account certificate transfers are not implemented by the local CA registry.

AWS references: [Manage your CA certificates](https://docs.aws.amazon.com/iot/latest/developerguide/manage-your-CA-certs.html), [RegisterCACertificate](https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCACertificate.html), [RegisterCertificate](https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCertificate.html), [Just-in-time registration](https://docs.aws.amazon.com/iot/latest/developerguide/auto-register-device-cert.html), [Just-in-time provisioning](https://docs.aws.amazon.com/iot/latest/developerguide/jit-provisioning.html).
