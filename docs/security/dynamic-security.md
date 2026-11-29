# Dynamic security

MQExtended has Mosquitto's dynamic security plugin built in, so a deployment that manages users, groups and roles with `mosquitto_ctrl dynsec` keeps working unchanged. It is a Rust port of `plugins/dynamic-security`, not the C plugin; no plugin is loaded.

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
2. the `MOSQUITTO_DYNSEC_PASSWORD` environment variable,
3. a generated password, written to `<policy file>.pw`.

An unreadable or invalid policy file stops the broker. Mosquitto would continue with an empty policy; MQExtended refuses to start without its access rules.

## In a cluster

The policy is replicated state. Every `mosquitto_ctrl` change goes through the log, so all nodes enforce it at the same point, and each node writes its own copy of the JSON file. The response comes back once, from the node that received the request. Passwords are replicated as hashes, never in plaintext.

- Put the existing `dynamic-security.json` on the node with the lowest id for the first start of the cluster. That node imports it once; the other nodes receive it through the log.
- Configure the plugin on every node and set `options.config_file` to a writable path.
- After bootstrap the replicated state is authoritative. Change the policy with `mosquitto_ctrl`; editing a node's policy file has no effect.

## Differences from the C plugin

- JSON key order and whitespace in the saved policy and in responses can differ; the content is the same. In the policy file, when an object repeats a key or uses the same key with different capitalisation, the first occurrence is used, as in Mosquitto. This is not the duplicate-key rule for the broker configuration.
- `getClient` and verbose `listClients` report the connections of the node that answers. That node picks the clients of a verbose page from its policy when the request arrives; a client that another administrator's concurrent change moves onto the page shows no connections in that response.
- The per-command audit log lines are not reproduced.
