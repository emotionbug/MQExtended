# Registry and Jobs events

Registry and Jobs monitoring events are off by default. To enable them, grant the HTTPS credentials `iot:UpdateEventConfigurations` and `iot:DescribeEventConfigurations` on `*`. Use the [local HTTPS endpoint](endpoint.md) and its TLS CA bundle:

```sh
aws iot update-event-configurations \
  --endpoint-url https://127.0.0.1:8843 --ca-bundle ca.pem \
  --event-configurations '{"THING":{"Enabled":true},"THING_GROUP_MEMBERSHIP":{"Enabled":true}}'
aws iot describe-event-configurations \
  --endpoint-url https://127.0.0.1:8843 --ca-bundle ca.pem
```

`PATCH /event-configurations` changes only the options you specify. Use the exact key `Enabled`. `GET /event-configurations` reports the event types; the creation and last-modified timestamps appear after the first change. Settings belong to the endpoint's account and region. They survive restart in SQL mode or in a saved standalone store, not in memory-only mode.

| Option | Topic below `$aws/events/` |
| --- | --- |
| `THING` | `thing/{thing}/{created,updated,deleted}` |
| `THING_TYPE` | `thingType/{type}/{created,updated,deleted}` |
| `THING_GROUP` | `thingGroup/{group}/{created,updated,deleted}` |
| `THING_TYPE_ASSOCIATION` | `thingTypeAssociation/thing/{thing}/thingType/{type}/{added,removed}` |
| `THING_GROUP_MEMBERSHIP` | `thingGroupMembership/thingGroup/{group}/thing/{thing}/{added,removed}` |
| `THING_GROUP_HIERARCHY` | `thingGroupHierarchy/thingGroup/{parent}/childThingGroup/{child}/{added,removed}` |
| `JOB` | `job/{jobId}/{completed,canceled,deleted}` |
| `JOB_EXECUTION` | `jobExecution/{jobId}/{succeeded,failed,rejected,canceled,removed,deleted}` |

To receive events, connect via the AWS IoT MQTT listener and allow `iot:Subscribe` for the event filter and `iot:Receive` for the corresponding topics. Events are non-retained JSON published at QoS 1. Deduplicate by `eventId`; it is stable when the same command is replayed.

Registry payload timestamps are in Unix milliseconds. Resource and relationship IDs match between add and remove events for the same resource or relationship. Type deprecation and undeprecation produce type update events. Tag edits, no-ops, rejected operations, and rolled-back provisioning mutations do not produce registry events.

Jobs monitoring events describe committed job or execution transitions. They are separate from the device's private Jobs replies and notifications under `$aws/things/`. Deleting a thing marks its pending executions as `REMOVED` and completes any uncanceled job with no pending executions left. A newly registered thing with the same name does not inherit those executions.

`POLICY`, `CERTIFICATE`, and `CA_CERTIFICATE` are not configurable through this API. Enabling any of them rejects the entire update; they always read as disabled here.

The local registry limits are 16,384 things, 4,096 thing types, 4,096 static thing groups, 1,024 direct members per static group, and 20,000 billing groups. Attribute and tag data and billing-group descriptions share a 64 MiB budget. These limits apply even when events are disabled. Deleting a leaf thing group removes its direct memberships in the same operation, so the direct-member limit also bounds the resulting membership events. Billing groups do not emit static thing-group events.
