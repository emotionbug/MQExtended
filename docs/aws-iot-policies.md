# Local AWS IoT policies

MQExtended's [local AWS IoT endpoint](aws-iot-endpoint.md) stores managed IoT policies, their versions, tags, and attachments in broker state. AWS CLI and SDK clients can create, read, list, version, tag, attach, detach, and delete policies through that endpoint. The endpoint stores up to 4,096 policies. A policy has at most five versions; only the default is evaluated. A policy can attach to a registered certificate or static thing group in the configured AWS region and account. A certificate or thing group can have at most ten attached policies. Delete non-default versions and detach all targets before deleting a policy.

Use a scoped local SigV4 credential for management. `GetEffectivePolicies` and `TestAuthorization` both require their own account-wide (`"resource": "*"`) grant. They do not contact AWS, call an authorizer or STS, or change attachments or the default version.

## Inspect and test policies

`GetEffectivePolicies` returns each effective policy's name, ARN and current default document:

- A certificate principal alone lists direct attachments.
- A thing name alone lists policies attached to that thing's groups and their ancestors.
- A certificate and a thing name combine those sets only if that certificate is attached to that thing.
- A group principal includes its ancestor groups. When also naming a thing, the thing must be a member of that group or one of its descendants.

`TestAuthorization` evaluates `CONNECT`, `PUBLISH`, `SUBSCRIBE`, and `RECEIVE`. Supply one to ten `authInfos`, with concrete same-account IoT ARNs (`client/`, `topic/`, or `topicfilter/` as appropriate). To include connection context, supply the intended MQTT client ID. The named certificate must be registered; the test evaluates policy, not certificate validity, activation, or TLS authentication. When the certificate is attached and the client ID matches the thing name, the test includes the thing's group and ancestor policies. As with live native MQTT, an exclusive certificate can supply `ThingName` even if the client ID differs, but then group grants, the thing type, and its attributes are not derived.

An `authInfo` is `ALLOWED` only if every resource has an allow and none is explicitly denied. An explicit deny on any resource produces `EXPLICIT_DENY`; otherwise an ungranted resource produces `IMPLICIT_DENY`. Results include supporting policy names/ARNs and unresolved context keys relevant to the request. Policy lists combine evidence across the resources, so a policy can allow or deny one resource and not match another.

`policyNamesToAdd` evaluates additional existing default versions as if attached; `policyNamesToSkip` omits named policies from the set. For a hypothetical test with no principal, add at least one policy explicitly. A name may not appear in both lists. A hypothetical request does not create a thing association. Cognito identities and pools, cross-account policy evaluation, and live IAM policy simulation are not supported.

With `LOCAL_IOT_URL` pointing at a configured local endpoint, and `CERT_ARN`, `THING_NAME`, and `TOPIC_ARN` set to local values:

```sh
aws iot --endpoint-url "$LOCAL_IOT_URL" get-effective-policies \
  --principal "$CERT_ARN" --thing-name "$THING_NAME"
aws iot --endpoint-url "$LOCAL_IOT_URL" test-authorization \
  --principal "$CERT_ARN" --client-id "$THING_NAME" \
  --auth-infos "[{\"actionType\":\"PUBLISH\",\"resources\":[\"$TOPIC_ARN\"]}]"
```

## Policy language

Use `Effect`, `Action`, and `Resource`; `Statement`, `Action`, and `Resource` accept either a single value or a nonempty list. `Allow` and `Deny` are case-sensitive. Actions are case-insensitive; resource ARNs are case-sensitive. IAM wildcards `*` and `?` are available in patterns. MQTT `+` and `#` are literal in a policy, including `topicfilter/` ARNs. A subscribe allow does not grant receive access.

Set `"Version": "2012-10-17"` to use variables in a resource's ARN resource portion or in a string condition value. The evaluator supports:

- `iot:ClientId` from the actual or simulated MQTT client ID.
- `iot:Connection.Thing.ThingName` from a verified registry association, never inferred from a topic or a client ID alone.
- `iot:Connection.Thing.ThingTypeName` and `iot:Connection.Thing.Attributes[name]` from a verified thing whose name matches the MQTT client ID.
- `iot:Connection.Thing.IsAttached` from the certificate's binding to the thing named by the MQTT client ID.
- `${*}`, `${?}`, and `${$}` for literal special characters.

Values are substituted as literals, never as policy wildcards. Clients normally choose their own client IDs, so a policy granting `Connect` to `client/${iot:ClientId}` does not constrain which ID they can claim. Use the authenticated thing name or explicitly restricted client IDs for identity-scoped permissions.

Supported condition operators are `StringEquals`, `StringLike`, `StringNotEquals`, `StringNotLike`, `Bool` for `IsAttached`, `Null`, and the `IfExists` forms of the supported string and boolean operators. All condition clauses must match; lists of values are alternatives (or none may match for a negated string operator). `Null` and `IfExists` can match known absence; an unavailable or unknown context does not grant access by substituting a value. Unsupported keys, operators, variables, and statement fields are rejected when creating a policy or a new version.

HTTPS credentials-provider grants still require a direct certificate policy. A Thing header cannot set an MQTT client ID, thing type, or attribute. If a deny on the certificate or an applicable thing group could match but uses context unavailable to that path, the request is denied rather than ignoring that restriction.
