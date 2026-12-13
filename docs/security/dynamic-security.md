# Dynamic security

Use `mosquitto_ctrl dynsec` to change clients, groups and roles while the broker runs. MQExtended includes a Rust implementation of the Mosquitto plugin in both the full and lite builds. For static policies, use [password and ACL files](../operate/configuration.md#client-access) instead.

## Enabling it

Add the built-in plugin to your [broker configuration](../operate/configuration.md). Its `path` selects the implementation by filename; MQExtended does not open a shared library. Merge this global declaration into your existing configuration:

```json
{
  "plugins": [
    {
      "path": "mosquitto_dynamic_security.so",
      "options": { "config_file": "/var/lib/mqextended/dynamic-security.json" }
    }
  ]
}
```

- `options.config_file` points to a separate policy file with clients, groups, roles and ACLs. It still uses Mosquitto's Dynamic Security JSON format; existing files load unchanged. Do not pass the policy file as the broker's `-c` argument.
- See [supported plugins and their configuration limits](../reference/mosquitto-compatibility.md#plugins) before combining plugins on a listener.

Authentication and ACL checks run in the plugin's order, after or alongside `password_file` and `acl_file` exactly as Mosquitto combines them. Control requests on `$CONTROL/dynamic-security/v1` get Mosquitto's JSON responses, so `mosquitto_ctrl` and other tools need no change.

## First start without a policy file

When the configured policy file does not exist, MQExtended creates it as the plugin does, with an `admin` client whose password comes from, in order:

1. the first line of the file set by the plugin's `password_init_file` option,
2. the `MOSQUITTO_DYNSEC_PASSWORD` environment variable (at least 12 bytes),
3. a generated password, written to `<policy file>.pw`.

An unreadable or invalid policy file stops the broker. Mosquitto would continue with an empty policy; MQExtended refuses to start without its access rules.

## In a cluster

The first policy committed to SQL becomes the cluster policy. A lower node ID does not give a local file priority.

1. Configure the same plugin on every broker. Give each one a writable local `options.config_file` path.
2. Start **one** broker with your existing `dynamic-security.json` or the intended initial credentials. Verify administrator access before starting the others. This avoids two brokers trying to initialize different policies.
3. Use `mosquitto_ctrl` for subsequent changes. Each broker applies changes from the journal and writes its own JSON copy. Editing one of those files cannot replace the committed policy.

Only the broker receiving a control request sends the reply. Passwords enter the shared state as hashes.

## Differences from the C plugin

- JSON key order and whitespace in the saved policy and in responses can differ; the content is the same. In the policy file, when an object repeats a key or uses the same key with different capitalisation, the first occurrence is used, as in Mosquitto. This is not the duplicate-key rule for the broker configuration.
- `getClient` and verbose `listClients` report the connections of the node that answers. That node picks the clients of a verbose page from its policy when the request arrives; a client that another administrator's concurrent change moves onto the page shows no connections in that response.
- The per-command audit log lines are not reproduced.
