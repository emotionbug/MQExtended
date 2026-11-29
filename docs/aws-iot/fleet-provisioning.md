# Fleet Provisioning

MQExtended implements the [AWS IoT Fleet Provisioning MQTT API](https://docs.aws.amazon.com/iot/latest/developerguide/fleet-provision-api.html) and the signed REST APIs for template and version management, `CreateProvisioningClaim`, and `RegisterThing`. By default both provisioning flows use your local CA and registry. Neither needs an AWS account or assumes an AWS role. You can configure an optional [certificate-provider override](certificate-provider.md) for `CreateCertificateFromCsr` on MQTT only; generated keys and certificate operations on HTTPS still use the local CA.

[Just-in-time provisioning (JITP)](certificate-authorities.md#automatic-provisioning-jitp) reuses the configured roles and the template engine on a pinned direct mTLS CA listener. JITP enrolls a device's pre-issued certificate, and does not require the local signing `ca` or a bootstrap certificate.

## Configure trust and scope

1. For fleet provisioning, set up the [AWS IoT HTTPS endpoint](endpoint.md). Configure a dedicated device signing `ca` and a TCP MQTT TLS listener with `aws_iot_certificate: true`, `require_certificate: true`, and a trust store that includes the signing CA. Bootstrap is not available on ordinary MQTT, WSS, custom-authorizer, PROXY, domain-bound, or just-in-time enrollment listeners.
2. In the endpoint JSON, add explicit local provisioning roles. The ARN is a label for this configuration, not a credential. The role permits creation of new thing names within its prefix and attachment of only the listed, already existing local policies, thing types and thing groups. Include each allowed group's ancestors in `thing_groups` when using a hierarchy. Give device operators permission to select templates, not to edit their policies or the operator configuration.

   ```json
   {
     "fleet_provisioning": {
       "roles": {
         "arn:aws:iam::123456789012:role/local-enrollment": {
           "thing_name_prefix": "factory-",
           "policies": ["factory-connect"],
           "thing_types": ["factory-sensor"],
           "thing_groups": ["manufacturing"]
         }
       },
       "register_thing_role": "arn:aws:iam::123456789012:role/local-enrollment",
       "claim_certificates": {}
     }
   }
   ```

   `register_thing_role` and `claim_certificates` are optional; omit the former to forbid inline REST `RegisterThing`. Use the same roles, CA trust, and claim certificate mapping on every serving node. Changes to endpoint JSON take effect at restart.
3. Create the referenced device policy, thing groups and type before enrolling devices. An existing device policy can use `iot:Connection.Thing.ThingName` for `iot:Connect` so a new certificate cannot connect as an unrelated thing. Give the deployment credential the template lifecycle actions it needs. Create and list use `"resource": "*"`; actions on a named template use `arn:aws:iot:REGION:ACCOUNT:provisioningtemplate/NAME`. Creating a template or changing its role also requires `iam:PassRole` on its exact role ARN. Template creation with initial tags additionally requires `iot:TagResource` on `"*"`.

## Create a template

Save a document like this as `factory.json`. The role allows `factory-` names, not arbitrary names, and enforces that the policy and group are approved literals.

```json
{
  "Parameters": { "Serial": { "Type": "String" } },
  "Resources": {
    "thing": {
      "Type": "AWS::IoT::Thing",
      "Properties": {
        "ThingName": { "Fn::Join": ["", ["factory-", { "Ref": "Serial" }]] },
        "AttributePayload": { "serial": { "Ref": "Serial" } },
        "ThingTypeName": "factory-sensor",
        "ThingGroups": ["manufacturing"]
      }
    },
    "certificate": {
      "Type": "AWS::IoT::Certificate",
      "Properties": {
        "CertificateId": { "Ref": "AWS::IoT::Certificate::Id" },
        "Status": "ACTIVE",
        "ThingPrincipalType": "EXCLUSIVE_THING"
      }
    },
    "policy": {
      "Type": "AWS::IoT::Policy",
      "Properties": { "PolicyName": "factory-connect" }
    }
  },
  "DeviceConfiguration": { "serial": { "Ref": "Serial" } }
}
```

Use the `aws_local` helper from the endpoint guide for all commands:

```sh
aws_local iot create-provisioning-template --template-name factory --enabled \
  --provisioning-role-arn arn:aws:iam::123456789012:role/local-enrollment \
  --template-body file://factory.json
aws_local iot create-provisioning-template-version --template-name factory \
  --template-body file://factory.json --set-as-default
```

Templates are disabled unless you enable them. Changing the default version takes effect on the next enrollment; deleting a template does not remove devices provisioned with it. A template can have five versions, and you cannot delete the default version directly. Fleet provisioning uses the default `FLEET_PROVISIONING` type. A `JITP` template cannot be used for a claim or MQTT enrollment, and CA registration cannot select a fleet template.

## Get a bootstrap certificate

- **Trusted user:** Give the installer a separate local credential with only `iot:CreateProvisioningClaim` on the factory template ARN. Run `aws_local iot create-provisioning-claim --template-name factory` using that credential. Transfer the returned `certificatePem` and `keyPair.PrivateKey` to the device securely. The claim is usable only for that template and expires in five minutes, including at the TLS certificate level; it does not appear in `ListCertificates`.
- **Static claim:** Provision a TLS client certificate trusted by that MQTT listener. Enroll it as `ACTIVE` using the certificate control API, for example `register-certificate-without-ca`. Leave it unattached to any thing or IoT policy. Put the lowercase SHA-256 fingerprint of its DER certificate in `claim_certificates` with an explicit list of allowed template names, for example `"<64-hex-fingerprint>": ["factory"]`. The config and active enrollment are both required. A `SNI_ONLY` certificate registered without a CA requires MQTT TLS SNI, so connect by DNS name rather than bare IP. Deactivate a compromised static bootstrap certificate immediately.

## Provision the device

1. Connect with the bootstrap certificate and key using a new client ID starting with `mqx-bootstrap-`. Use Clean Session/Clean Start, no persistent session and no Will. Bootstrap sessions may not publish or subscribe to application data and cannot resume the enrolled device's session.
2. Subscribe to the exact `/accepted` and `/rejected` topics below before publishing. All topics start with `$aws/`. Choose `json` or `cbor`; CBOR requests use maps with text keys and values.

   | Request topic | Payload |
   | --- | --- |
   | `$aws/certificates/create/json` | Empty payload (returns a new certificate and private key) |
   | `$aws/certificates/create-from-csr/json` | `{"certificateSigningRequest":"<signed PEM CSR>"}` (the private key stays on the device) |
   | `$aws/provisioning-templates/factory/provision/json` | `{"certificateOwnershipToken":"<returned token>","parameters":{"Serial":"1234"}}` |

3. Send `provision` on the **same TLS/MQTT connection** as the create request. A new certificate is `PENDING_ACTIVATION` until atomic registration succeeds. The single-use ownership token expires within one hour and is not transferable to another connection, even with the same claim certificate and client ID. If disconnected, reconnect and start again: the broker drops a request still in progress when the connection closes, is taken over, or the broker shuts down. Unused pending certificates are removed after expiry; deleting a pending certificate immediately invalidates its token. A trusted-user claim cannot complete an enrollment after its five-minute expiry.
4. On success, save the permanent certificate and returned private key (or your CSR key), disconnect the claim session, and reconnect as the returned `thingName` using the device certificate. Treat the secret-bearing replies as sensitive. The broker writes them only to the still-authorized origin connection, never publishes them to matching subscribers, and never retains or queues them for later delivery.

## Supported template features and limits

- `String` parameters with defaults, literal values, `Ref`, `Fn::Join`, and `Fn::FindInMap` on thing names, attributes and `DeviceConfiguration`. JSON template bodies are limited to 10,240 bytes. MQTT request and response payloads are limited to 64 KiB. Use a new thing name: provisioning does not update an existing thing, reassign an existing attachment, or override groups or attributes.
- Exactly one thing and one certificate, up to ten policies named by literal `PolicyName`. `ThingTypeName` and names in `ThingGroups` must be literal. Certificate status is `ACTIVE` (default) or `INACTIVE`; an intentionally inactive, successfully attached certificate remains registered but cannot authenticate. The principal relationship may be `EXCLUSIVE_THING` or `NON_EXCLUSIVE_THING`.
- MQTT templates must use the reserved `AWS::IoT::Certificate::Id` reference. REST `RegisterThing` instead accepts **one** `CertificateId` for an unattached, valid, inactive local certificate, or a `CertificateSigningRequest` for local issuance; both forms use the configured `register_thing_role` and return public certificate PEM and resource ARNs.
- Pre-provisioning hooks, inline policy creation, certificate/CA PEM in a provisioning template, billing groups, package versions, arbitrary functions and override settings are not supported. Requests using them fail rather than partially enrolling a device.

The [loopback SDK and MQTT/TLS test](../../scripts/test-iot-provisioning-sdk.py) uses the same dependencies as the [SDK smoke test](../contributing/testing.md#client-sdk-interoperability) and generates throwaway credentials locally.
