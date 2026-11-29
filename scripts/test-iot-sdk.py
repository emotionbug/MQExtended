#!/usr/bin/env python3
"""Exercise the opt-in JSON/TLS endpoints using boto3. All endpoints are loopback."""

import contextlib
import json
import os
import queue
import secrets
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import boto3
import paho.mqtt.client as mqtt
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError


REGION = "us-east-1"
ACCOUNT = "123456789012"
BINARY = Path(os.environ.get("MQEXTENDED_BIN", "target/debug/mqextended")).resolve()


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def denied(call, status):
    try:
        call()
    except ClientError as error:
        assert error.response["ResponseMetadata"]["HTTPStatusCode"] == status, error
    else:
        raise AssertionError(f"expected status {status}")


@contextlib.contextmanager
def broker(directory, control):
    with (directory / "broker.log").open("ab") as log:
        process = subprocess.Popen([BINARY, "-c", "broker.json"], cwd=directory, stdout=log, stderr=log,
                                   env={**os.environ, "TOKIO_WORKER_THREADS": "2"})
        try:
            deadline = time.monotonic() + 30
            while True:
                if process.poll() is not None:
                    raise RuntimeError((directory / "broker.log").read_text())
                try:
                    control.describe_endpoint(endpointType="iot:Data-ATS")
                    break
                except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)
            yield
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
            if process.returncode:
                raise RuntimeError((directory / "broker.log").read_text())


def exercise_device(directory, mqtt_port, control, data, jobs, cert):
    (directory / "device.pem").write_text(cert["certificatePem"])
    key = directory / "device.key"
    key.write_text(cert["keyPair"]["PrivateKey"])
    key.chmod(0o600)

    @contextlib.contextmanager
    def connection(client_id):
        result, subscriptions, packets = queue.Queue(), queue.Queue(), queue.Queue()
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                             protocol=mqtt.MQTTv311, reconnect_on_failure=False)
        client.tls_set(str(directory / "root.pem"), str(directory / "device.pem"), str(key))
        client.on_connect = lambda c, u, flags, reason, props: result.put(reason.value)
        client.on_disconnect = lambda c, u, flags, reason, props: result.put(None)
        client.on_subscribe = lambda c, u, mid, codes, props: subscriptions.put([s.value for s in codes])
        client.on_message = lambda c, u, msg: packets.put((msg.topic, msg.payload))
        client.connect("127.0.0.1", mqtt_port)
        client.loop_start()
        try:
            yield client, result.get(timeout=5), subscriptions, packets
        finally:
            client.disconnect()
            client.loop_stop()

    with connection("not-authorized") as (_, code, _, _):
        assert code != 0, "a registered certificate is not authority for every client ID"
    with connection("kitchen") as (client, code, subscriptions, packets):
        assert code == 0
        reply_topic = "$aws/things/kitchen/shadow/name/mode/get/accepted"
        client.subscribe([("alerts/hot", 1), (reply_topic, 1)])
        assert subscriptions.get(timeout=5) == [1, 1]
        info = data.get_connection(clientId="kitchen")
        assert info["connected"] and info["thingName"] == "kitchen"
        assert not ({"sourceIp", "sourcePort", "targetIp", "targetPort", "vpcEndpointId"} & info.keys())
        denied(lambda: data.get_connection(clientId="another-device", includeSocketInformation=True), 403)
        socket_info = data.get_connection(clientId="kitchen", includeSocketInformation=True)
        assert (socket_info["sourceIp"], socket_info["sourcePort"]) == client.socket().getsockname()
        assert (socket_info["targetIp"], socket_info["targetPort"]) == client.socket().getpeername()
        assert "vpcEndpointId" not in socket_info
        first = data.list_subscriptions(clientId="kitchen", maxResults=1)
        rest = data.list_subscriptions(clientId="kitchen", maxResults=1, nextToken=first["nextToken"])
        assert {s["topicFilter"] for s in first["subscriptions"] + rest["subscriptions"]} == {"alerts/hot", reply_topic}
        # No subscription on 'direct/kitchen'; confirmation requires a real MQTT PUBACK.
        ack = data.send_direct_message(clientId="kitchen", topic="direct/kitchen",
                                       confirmation=True, timeout=3, payload=b"\x00direct\xff")
        assert ack["traceId"] and packets.get(timeout=5) == ("direct/kitchen", b"\x00direct\xff")
        event_topic = "$aws/events/thing/thermostat/created"
        client.subscribe(event_topic, qos=1)
        assert subscriptions.get(timeout=5) == [1]
        thing = control.create_thing(thingName="thermostat")
        received, body = packets.get(timeout=5)
        event = json.loads(body)
        assert received == event_topic and event["thingId"] == thing["thingId"] and event["operation"] == "CREATED"
        client.publish("$aws/things/kitchen/shadow/name/mode/get", b'{"clientToken":"mqtt-smoke"}', qos=1)
        received, body = packets.get(timeout=5)
        assert received == reply_topic and json.loads(body)["clientToken"] == "mqtt-smoke"
        data.publish(topic="sensor/kitchen", qos=1, payload=b'{"temp":25,"owner":"not-the-rule-owner"}')
        received, body = packets.get(timeout=5)
        assert received == "alerts/hot" and json.loads(body) == {
            "temp": 25, "owner": ACCOUNT, "root": 5, "squared": 625, "sensor": "K-kitchen",
        }
        # Jobs replies are private to the publishing session, without a subscription.
        client.publish("$aws/things/kitchen/jobs/get", b'{"clientToken":"queue"}', qos=1)
        received, body = packets.get(timeout=5)
        assert received == "$aws/things/kitchen/jobs/get/accepted"
        body = json.loads(body)
        assert body["clientToken"] == "queue" and body["queuedJobs"][0]["jobId"] == "status"
        execution = jobs.start_next_pending_job_execution(thingName="kitchen")["execution"]
        assert execution["jobId"] == "status" and execution["status"] == "IN_PROGRESS"
        jobs.update_job_execution(thingName="kitchen", jobId="status", status="SUCCEEDED",
                                  executionNumber=execution["executionNumber"], expectedVersion=execution["versionNumber"])
        data.delete_connection(clientId="kitchen", cleanSession=True, preventWillMessage=True)
        info = data.get_connection(clientId="kitchen")
        assert not info["connected"] and info["disconnectReason"] == "API_INITIATED_DISCONNECT"
    control.update_certificate(certificateId=cert["certificateId"], newStatus="INACTIVE")
    with connection("kitchen") as (_, code, _, _):
        assert code != 0, "an inactive certificate must not resume device access"


def exercise_billing(control, limited):
    name = "cost-east"
    tags = [{"Key": "department", "Value": "sensors"}]
    group = control.create_billing_group(billingGroupName=name, tags=tags)
    group_arn = f"arn:aws:iot:{REGION}:{ACCOUNT}:billinggroup/{name}"
    assert group["billingGroupArn"] == group_arn
    assert control.list_tags_for_resource(resourceArn=group_arn)["tags"] == tags
    denied(lambda: control.create_billing_group(billingGroupName="cost-untaggable", tags=tags), 403)
    control.create_billing_group(billingGroupName="cost-west")
    first = control.list_billing_groups(namePrefixFilter="cost-", maxResults=1)
    last = control.list_billing_groups(namePrefixFilter="cost-", maxResults=1, nextToken=first["nextToken"])
    assert [g["groupName"] for g in first["billingGroups"] + last["billingGroups"]] == ["cost-east", "cost-west"]
    details = control.describe_billing_group(billingGroupName=name)
    new = control.update_billing_group(billingGroupName=name, expectedVersion=details["version"],
                                       billingGroupProperties={"billingGroupDescription": "warehouse sensors"})
    assert new["version"] > details["version"]
    denied(lambda: control.delete_billing_group(billingGroupName=name, expectedVersion=details["version"]), 409)
    thing = control.create_thing(thingName="billing-meter", billingGroupName=name)
    assert control.describe_thing(thingName="billing-meter")["billingGroupName"] == name
    assert control.list_things_in_billing_group(billingGroupName=name)["things"] == ["billing-meter"]
    denied(lambda: control.add_thing_to_billing_group(thingName="billing-meter", billingGroupName="cost-west"), 400)
    control.remove_thing_from_billing_group(thingArn=thing["thingArn"], billingGroupArn=group_arn)
    assert "billingGroupName" not in control.describe_thing(thingName="billing-meter")
    denied(lambda: limited.add_thing_to_billing_group(thingName="billing-meter", billingGroupName=name), 403)
    assert control.list_things_in_billing_group(billingGroupName=name)["things"] == []
    control.add_thing_to_billing_group(thingName="billing-meter", billingGroupName=name)
    control.delete_billing_group(billingGroupName="cost-west")
    return group["billingGroupId"]


def exercise_cluster(directory, session, options):
    def stop(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise

    with contextlib.ExitStack() as cleanup:
        reserved = []
        for _ in range(3):
            ports = []
            for _ in range(3):
                sock = cleanup.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                ports.append((sock, sock.getsockname()[1]))
            reserved.append(ports)
        peers = {str(i): f"127.0.0.1:{ports[2][1]}" for i, ports in enumerate(reserved, 1)}
        nodes, clients = [], []
        for i, ports in enumerate(reserved, 1):
            node = directory / f"node-{i}"
            node.mkdir()
            mqtt_port, https_port, _ = (p for _, p in ports)
            authority = f"127.0.0.1:{https_port}"
            iot = json.loads((directory / "iot.json").read_bytes())
            iot.update(bind=authority, endpoint_address=authority,
                       certfile=str(directory / "server.pem"), keyfile=str(directory / "server.key"))
            del iot["ca"]  # This scenario exercises replication, not issuance.
            write_json(node / "iot.json", iot)
            write_json(node / "broker.json", {
                "listeners": [{"host": "127.0.0.1", "port": mqtt_port}], "allow_anonymous": False,
                "aws_iot_config": str(node / "iot.json"), "auto_recover": False,
                "cluster": {"node_id": i, "bind": peers[str(i)], "peers": peers, "data_dir": str(node / "raft"),
                            "storage_reserve": 0, "insecure_plaintext": True},
            })
            for sock, _ in ports:
                sock.close()
            log = cleanup.enter_context((node / "broker.log").open("wb"))
            process = subprocess.Popen([BINARY, "-c", "broker.json"], cwd=node, stdout=log, stderr=log,
                                       env={**os.environ, "TOKIO_WORKER_THREADS": "2"})
            cleanup.callback(stop, process)
            nodes.append(process)
            local = {**options, "endpoint_url": "https://" + authority}
            clients.append((session.client("iot", **local), session.client("iot-data", **local)))

        def ready(index):
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and nodes[index].poll() is None:
                try:
                    clients[index][0].describe_endpoint()
                    return
                except (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError):
                    pass
                except ClientError as error:
                    if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                        raise
                time.sleep(0.05)
            raise RuntimeError((directory / f"node-{index + 1}" / "broker.log").read_text())

        for i in range(3):
            ready(i)
        thing = clients[0][0].create_thing(thingName="cluster-device")
        shadow = clients[1][1].update_thing_shadow(thingName="cluster-device", payload=b'{"state":{"reported":{"boot":3}}}')
        version = json.load(shadow["payload"])["version"]
        # Remove the node that accepted the registry mutation; the other two still form a quorum.
        stop(nodes[0])
        ready(2)
        assert clients[2][0].describe_thing(thingName="cluster-device")["thingId"] == thing["thingId"]
        doc = json.load(clients[2][1].get_thing_shadow(thingName="cluster-device")["payload"])
        assert doc["version"] == version and doc["state"]["reported"] == {"boot": 3}


def run(directory):
    https_port = port()
    authority = f"127.0.0.1:{https_port}"
    pem = directory / "root.pem"
    billing_secret = secrets.token_urlsafe(32)
    secret = secrets.token_urlsafe(32)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-sha256",
        "-subj", "/CN=mqx-loopback", "-addext", "subjectAltName=IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign",
        "-keyout", str(directory / "root.key"), "-out", str(pem),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-keyout", "server.key", "-out", "server.csr"], cwd=directory, check=True, capture_output=True)
    (directory / "server.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "x509", "-req", "-in", "server.csr", "-CA", "root.pem", "-CAkey", "root.key",
                    "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "server.ext"],
                   cwd=directory, check=True, capture_output=True)
    actions = (
        "CreateRoleAlias UpdateRoleAlias DescribeRoleAlias "
        "DescribeEndpoint CreateThing DescribeThing UpdateThing CreateThingType ListThings "
        "UpdateThingShadow GetThingShadow DeleteThingShadow ListNamedShadowsForThing Publish GetRetainedMessage ListRetainedMessages "
        "GetConnection DeleteConnection ListSubscriptions SendDirectMessage "
        "CreateKeysAndCertificate UpdateCertificate AttachThingPrincipal ListThingPrincipals CreatePolicy AttachPolicy "
        "ListTagsForResource DescribeEventConfigurations UpdateEventConfigurations "
        "GetEffectivePolicies TestAuthorization "
        "CreateBillingGroup DescribeBillingGroup ListBillingGroups UpdateBillingGroup DeleteBillingGroup "
        "AddThingToBillingGroup RemoveThingFromBillingGroup ListThingsInBillingGroup "
        "CreateTopicRule GetTopicRule CreateJob DescribeJobExecution StartNextPendingJobExecution UpdateJobExecution"
    ).split()
    approved_role = f"arn:aws:iam::{ACCOUNT}:role/enrollment"
    write_json(directory / "iot.json", {
        "bind": authority, "endpoint_address": authority,
        "certfile": "server.pem", "keyfile": "server.key", "region": REGION, "account": ACCOUNT,
        "ca": {"certfile": "root.pem", "keyfile": "root.key"},
        "credentials": [{"access_key": "MQXLOCALTEST", "secret_key": secret,
                         "allow": [{"action": f"iot:{a}", "resource": "*"} for a in actions] + [
                             {"action": "iot:TagResource", "resource": f"arn:aws:iot:{REGION}:{ACCOUNT}:rule/temperature"},
                             {"action": "iot:TagResource", "resource": f"arn:aws:iot:{REGION}:{ACCOUNT}:billinggroup/cost-east"},
                             {"action": "iam:PassRole", "resource": approved_role},
                             {"action": "iot:GetConnection", "resource": f"arn:aws:iot:{REGION}:{ACCOUNT}:client/kitchen",
                              "include_socket_information": True},
                             {"action": "iot:ListThingPrincipalsV2", "resource": f"arn:aws:iot:{REGION}:{ACCOUNT}:thing/kitchen"}]},
                        {"access_key": "MQXBILLINGLIMITED", "secret_key": billing_secret,
                         "allow": [{"action": "iot:AddThingToBillingGroup",
                                    "resource": f"arn:aws:iot:{REGION}:{ACCOUNT}:thing/billing-meter"}]}],
    })
    mqtt_port = port()
    while mqtt_port == https_port:
        mqtt_port = port()
    write_json(directory / "broker.json", {
        "listeners": [{"port": mqtt_port, "host": "127.0.0.1", "listener_allow_anonymous": False,
                       "cafile": str(pem), "certfile": str(directory / "server.pem"), "keyfile": str(directory / "server.key"),
                       "require_certificate": True, "aws_iot_certificate": True}],
        "aws_iot_config": str(directory / "iot.json"), "persistence": True,
        "persistence_location": str(directory), "auto_recover": False, "sys_interval": 0,
    })
    subprocess.run([BINARY, "--test-config", "-c", "broker.json"], cwd=directory, check=True)
    # Explicit credentials + endpoint and disabled metadata discovery; no AWS account lookup.
    session = boto3.Session(aws_access_key_id="MQXLOCALTEST", aws_secret_access_key=secret, region_name=REGION)
    options = {"endpoint_url": "https://" + authority, "verify": str(pem),
               "config": Config(connect_timeout=1, read_timeout=10, retries={"total_max_attempts": 1}, proxies={})}
    control = session.client("iot", **options)
    limited = boto3.Session(aws_access_key_id="MQXBILLINGLIMITED", aws_secret_access_key=billing_secret,
                            region_name=REGION).client("iot", **options)
    data = session.client("iot-data", **options)
    jobs = session.client("iot-jobs-data", **options)
    with broker(directory, control):
        assert control.describe_endpoint()["endpointAddress"] == authority
        billing_id = exercise_billing(control, limited)
        denied(lambda: control.create_role_alias(roleAlias="issuer", roleArn=approved_role + "-other"), 403)
        control.create_role_alias(roleAlias="issuer", roleArn=approved_role, credentialDurationSeconds=900)
        denied(lambda: control.update_role_alias(roleAlias="issuer", roleArn=approved_role + "-other"), 403)
        control.update_role_alias(roleAlias="issuer", credentialDurationSeconds=1200)
        description = control.describe_role_alias(roleAlias="issuer")["roleAliasDescription"]
        assert description["roleArn"] == approved_role and description["credentialDurationSeconds"] == 1200
        control.update_event_configurations(eventConfigurations={"THING": {"Enabled": True}})
        assert control.describe_event_configurations()["eventConfigurations"]["THING"]["Enabled"]
        denied(lambda: control.create_thing_type(thingTypeName="no-tag-grant", tags=[{"Key":"room","Value":"one"}]), 403)
        control.create_thing_type(thingTypeName="sensor")
        record = control.create_thing(thingName="kitchen", thingTypeName="sensor", attributePayload={"attributes": {"room": "one"}})
        assert record["thingArn"] == f"arn:aws:iot:{REGION}:{ACCOUNT}:thing/kitchen"
        denied(lambda: control.delete_thing(thingName="kitchen"), 403)
        described = control.describe_thing(thingName="kitchen")
        assert described["attributes"] == {"room": "one"}
        control.update_thing(thingName="kitchen", expectedVersion=described["version"], attributePayload={"attributes": {"room": "two"}})
        assert [t["thingName"] for t in control.list_things(thingTypeName="sensor")["things"]] == ["kitchen"]
        update = data.update_thing_shadow(thingName="kitchen", shadowName="mode", payload=b'{"state":{"desired":{"on":true}}}')
        document = json.load(update["payload"])
        assert document["version"] == 1
        denied(lambda: data.update_thing_shadow(thingName="kitchen", shadowName="mode", payload=b'{"state":{"reported":{"on":false}},"version":9}'), 409)
        assert data.list_named_shadows_for_thing(thingName="kitchen")["results"] == ["mode"]
        data.publish(topic="sensor/kitchen", qos=1, retain=True, payload=b"\x00\xffreading")
        assert data.get_retained_message(topic="sensor/kitchen")["payload"] == b"\x00\xffreading"
        stored = data.list_retained_messages()["retainedTopics"]
        assert [(s["topic"], s["qos"], s["payloadSize"]) for s in stored] == [("sensor/kitchen", 1, 9)]
        cert = control.create_keys_and_certificate(setAsActive=True)
        assert cert["keyPair"]["PrivateKey"].startswith("-----BEGIN ")
        arn = cert["certificateArn"]
        control.attach_thing_principal(thingName="kitchen", principal=arn, thingPrincipalType="EXCLUSIVE_THING")
        assert control.list_thing_principals(thingName="kitchen")["principals"] == [arn]
        objects = control.list_thing_principals_v2(thingName="kitchen", thingPrincipalType="EXCLUSIVE_THING")
        assert objects["thingPrincipalObjects"] == [{"principal": arn, "thingPrincipalType": "EXCLUSIVE_THING"}]
        denied(lambda: control.list_thing_principals_v2(thingName="another-device"), 403)
        prefix = f"arn:aws:iot:{REGION}:{ACCOUNT}:"
        statements = [{"Effect": "Allow", "Action": "iot:" + action, "Resource": prefix + resource} for action, resource in [
            ("Connect", "client/kitchen"), ("Subscribe", "topicfilter/alerts/hot"), ("Receive", "topic/alerts/hot"),
            ("Receive", "topic/direct/kitchen"),
            ("Subscribe", "topicfilter/$aws/events/thing/thermostat/created"), ("Receive", "topic/$aws/events/thing/thermostat/created"),
            ("Subscribe", "topicfilter/$aws/things/kitchen/shadow/name/mode/get/accepted"),
            ("Receive", "topic/$aws/things/kitchen/shadow/name/mode/get/accepted"),
            ("Publish", "topic/$aws/things/kitchen/shadow/name/mode/get"),
            ("Publish", "topic/$aws/things/kitchen/jobs/get"), ("Receive", "topic/$aws/things/kitchen/jobs/get/accepted"),
        ]]
        policy = {"Version": "2012-10-17", "Statement": statements}
        control.create_policy(policyName="kitchen", policyDocument=json.dumps(policy))
        control.attach_policy(policyName="kitchen", target=arn)
        effective = control.get_effective_policies(principal=arn, thingName="kitchen")
        assert [p["policyName"] for p in effective["effectivePolicies"]] == ["kitchen"]
        simulated = control.test_authorization(principal=arn, clientId="kitchen", authInfos=[
            {"actionType": "CONNECT", "resources": [prefix + "client/kitchen"]},
            {"actionType": "CONNECT", "resources": [prefix + "client/another"]},
        ])
        assert [v["authDecision"] for v in simulated["authResults"]] == ["ALLOWED", "IMPLICIT_DENY"]
        control.create_topic_rule(ruleName="temperature", tags="site=test%20lab", topicRulePayload={
            "sql": ("SELECT temp, accountid() AS owner, sqrt(temp) AS root, power(temp, 2) AS squared, "
                    "regexp_replace(topic(2), '^(k.*)$', 'K-$1') AS sensor FROM 'sensor/+' WHERE temp > 20"),
            "awsIotSqlVersion": "2016-03-23",
            "actions": [{"republish": {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/republish", "topic": "alerts/hot", "qos": 1}}],
        })
        assert control.get_topic_rule(ruleName="temperature")["rule"]["ruleName"] == "temperature"
        control.create_job(jobId="status", targets=[prefix + "thing/kitchen"], document='{"operation":"read-status"}')
        exercise_device(directory, mqtt_port, control, data, jobs, cert)
    with broker(directory, control):
        assert control.describe_thing(thingName="kitchen")["attributes"] == {"room": "two"}
        billing = control.describe_billing_group(billingGroupName="cost-east")
        assert billing["billingGroupId"] == billing_id
        assert billing["billingGroupProperties"]["billingGroupDescription"] == "warehouse sensors"
        assert control.list_things_in_billing_group(billingGroupName="cost-east")["things"] == ["billing-meter"]
        if cli := os.environ.get("AWS_CLI"):
            cli_env = {"PATH": os.defpath, "HOME": str(directory), "AWS_EC2_METADATA_DISABLED": "true",
                       "AWS_ACCESS_KEY_ID": "MQXLOCALTEST", "AWS_SECRET_ACCESS_KEY": secret,
                       "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "AWS_PAGER": ""}
            raw = subprocess.check_output([cli, "--endpoint-url", "https://" + authority, "--region", REGION,
                                           "--ca-bundle", str(pem), "--output", "json", "iot", "describe-thing",
                                           "--thing-name", "kitchen"], env=cli_env, timeout=15)
            assert json.loads(raw)["thingId"] == described["thingId"]
        assert control.list_thing_principals(thingName="kitchen")["principals"] == [arn]
        assert control.list_tags_for_resource(resourceArn=prefix + "rule/temperature")["tags"] == [{"Key":"site","Value":"test lab"}]
        doc = json.load(data.get_thing_shadow(thingName="kitchen", shadowName="mode")["payload"])
        assert doc["state"]["desired"] == {"on": True}
        assert data.get_retained_message(topic="sensor/kitchen")["payload"] == b"\x00\xffreading"
        assert control.describe_job_execution(thingName="kitchen", jobId="status")["execution"]["status"] == "SUCCEEDED"
        denied(lambda: jobs.describe_job_execution(thingName="kitchen", jobId="status"), 410)
        data.delete_thing_shadow(thingName="kitchen", shadowName="mode")
        denied(lambda: data.get_thing_shadow(thingName="kitchen", shadowName="mode"), 404)
    exercise_cluster(directory, session, options)
    print("Loopback TLS: AWS SDK, certificate policy, MQTT delivery, standalone restart and three-node replication passed")


if __name__ == "__main__":
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    with tempfile.TemporaryDirectory(prefix="mqx-iot-sdk-") as scratch:
        run(Path(scratch))
