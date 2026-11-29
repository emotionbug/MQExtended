#!/usr/bin/env python3
"""JITR and template-based JITP over verified loopback mTLS and signed AWS SDK requests."""

import contextlib
import hashlib
import json
import os
import queue
import runpy
import secrets
import socket
import ssl
import tempfile
import time
from pathlib import Path

import boto3
import paho.mqtt.client as mqtt
from botocore.config import Config

helpers = runpy.run_path(Path(__file__).with_name("test-iot-sdk.py"))
REGION, ACCOUNT = helpers["REGION"], helpers["ACCOUNT"]
port, write_json, broker, denied = (helpers[n] for n in ("port", "write_json", "broker", "denied"))
openssl = runpy.run_path(Path(__file__).with_name("test-iot-provisioning-sdk.py"))["openssl"]
PREFIX = f"arn:aws:iot:{REGION}:{ACCOUNT}:"
TELEMETRY = "jit/device"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/jitp"


def certificate(directory, name, extensions, ca="root"):
    openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
    (directory / f"{name}.ext").write_text(extensions)
    openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
            "-CAcreateserial", "-days", "1", "-extfile", f"{name}.ext", "-out", f"{name}.pem")


def pem(directory, name):
    return (directory / f"{name}.pem").read_text()


def fingerprint(directory, name):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem(directory, name))).hexdigest()


def tls(directory, name):
    ctx = ssl.create_default_context(cafile=str(directory / "root.pem"))
    ctx.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    return ctx


def first_contact(directory, listener, name, hostname="localhost"):
    """Send no MQTT data: enrollment happens only after possession is verified by TLS."""
    ctx = tls(directory, name)
    ctx.check_hostname = hostname is not None
    try:
        with socket.create_connection(("127.0.0.1", listener), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as session:
                assert session.recv(1) == b"", "first connection unexpectedly returned data"
    except (ssl.SSLError, ConnectionResetError):
        pass  # The peer may have rejected the TLS handshake, or closed before MQTT.


@contextlib.contextmanager
def connection(directory, listener, name, client_id):
    logins, subscriptions, messages = queue.Queue(), queue.Queue(), queue.Queue()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5,
                         reconnect_on_failure=False)
    client.tls_set_context(tls(directory, name))
    client.on_connect = lambda c, u, flags, reason, props: logins.put(reason.value)
    client.on_disconnect = lambda c, u, flags, reason, props: logins.put(None)
    client.on_subscribe = lambda c, u, mid, codes, props: subscriptions.put([code.value for code in codes])
    client.on_message = lambda c, u, msg: messages.put((msg.topic, msg.payload, msg.retain))
    client.connect("localhost", listener, clean_start=True)
    client.loop_start()
    try:
        yield client, logins.get(timeout=5), subscriptions, messages
    finally:
        client.disconnect()
        client.loop_stop()


def assert_quiet(messages):
    try:
        received = messages.get(timeout=0.25)
    except queue.Empty:
        return
    raise AssertionError(f"unexpected MQTT publication: {received}")


def make_policy(control, name, grants):
    control.create_policy(policyName=name, policyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "iot:" + verb, "Resource": PREFIX + resource,
        } for verb, resource in grants],
    }))


def exercise_jitp(directory, control, limited, listener, ca_id, data):
    cn, cert_id = ("AWS::IoT::Certificate::" + field for field in ("CommonName", "Id"))
    document = {"Parameters": {key: {"Type": "String"} for key in (cn, cert_id)}, "Resources": {
        "thing": {"Type": "AWS::IoT::Thing", "Properties": {
            "ThingName": {"Ref": cn}, "AttributePayload": {"enrolledBy": "jitp"}}},
        "cert": {"Type": "AWS::IoT::Certificate", "Properties": {"CertificateId": {"Ref": cert_id}, "Status": "ACTIVE"}},
        "policy": {"Type": "AWS::IoT::Policy", "Properties": {"PolicyName": "jitp-connect"}},
    }}
    body = json.dumps(document)
    named = {"templateName": "jitp-factory"}
    inline = {"roleArn": ROLE, "templateBody": body}

    def bind(client, config):
        return client.update_ca_certificate(certificateId=ca_id, newAutoRegistrationStatus="ENABLE", registrationConfig=config)

    def enrolled(name):
        principal = PREFIX + "cert/" + fingerprint(directory, name)
        certificate = control.describe_certificate(certificateId=fingerprint(directory, name))["certificateDescription"]
        assert certificate["status"] == "ACTIVE" and certificate["caCertificateId"] == ca_id
        assert control.list_thing_principals(thingName=name)["principals"] == [principal]
        thing = control.describe_thing(thingName=name)
        assert thing["attributes"] == {"enrolledBy": "jitp"}
        return thing["thingId"]

    make_policy(control, "jitp-connect", [("Connect", "client/meter-*"),
                                          ("Subscribe", "topicfilter/" + TELEMETRY), ("Receive", "topic/" + TELEMETRY)])
    control.create_provisioning_template(templateName=named["templateName"], type="JITP", enabled=True,
                                         provisioningRoleArn=ROLE, templateBody=body)
    assert control.describe_provisioning_template(templateName=named["templateName"])["type"] == "JITP"
    limited.update_ca_certificate(certificateId=ca_id, newAutoRegistrationStatus="DISABLE")
    for config in (named, inline):
        denied(lambda: bind(limited, config), 403)
    bind(control, named)
    assert control.describe_ca_certificate(certificateId=ca_id)["registrationConfig"]["templateName"] == named["templateName"]
    first_contact(directory, listener, "meter-named")
    thing_id = enrolled("meter-named")
    with connection(directory, listener, "meter-named", "meter-named") as (client, code, subscriptions, messages):
        assert code == 0
        client.subscribe(TELEMETRY, qos=1)
        assert subscriptions.get(timeout=5) == [1]
        data.publish(topic=TELEMETRY, qos=1, payload=b"provisioned")
        assert messages.get(timeout=5) == (TELEMETRY, b"provisioned", False)
    bind(control, inline)
    time.sleep(0.12)  # Independent enrollment candidates must respect this listener's published 100 ms limit.
    first_contact(directory, listener, "meter-inline")
    enrolled("meter-inline")
    # A CA-issued certificate cannot use its CN to claim a thing outside the configured role prefix.
    time.sleep(0.12)
    first_contact(directory, listener, "outside-prefix")
    denied(lambda: control.describe_thing(thingName="outside-prefix"), 404)
    denied(lambda: control.describe_certificate(certificateId=fingerprint(directory, "outside-prefix")), 404)
    return thing_id


def run(directory):
    ca_extensions = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    device_extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
    openssl(directory, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-days", "2", "-subj", "/CN=MQX loopback JITR issuer", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "root.key", "-out", "root.pem")
    # A second DER with the same CA key and subject must not enable the pinned issuer.
    openssl(directory, "req", "-new", "-x509", "-key", "root.key", "-set_serial", "112233", "-days", "2",
            "-subj", "/CN=MQX loopback JITR issuer", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "alternate.pem")
    certificate(directory, "server", "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                "subjectAltName=DNS:localhost,DNS:other.localhost,IP:127.0.0.1\n")
    for name in ("observer", "device", "second", "meter-named", "meter-inline", "outside-prefix"):
        certificate(directory, name, device_extensions)
    certificate(directory, "intermediate", ca_extensions)
    certificate(directory, "indirect", device_extensions, "intermediate")
    indirect_id = fingerprint(directory, "indirect")
    with (directory / "indirect.pem").open("a") as chain:
        chain.write(pem(directory, "intermediate"))
    second_id = fingerprint(directory, "second")
    with (directory / "second.pem").open("a") as chain:
        chain.write(pem(directory, "root"))
    (directory / "alternate-chain.pem").write_text(pem(directory, "device") + pem(directory, "alternate"))
    (directory / "alternate-chain.key").hardlink_to(directory / "device.key")

    ports = set()
    while len(ports) < 4:
        ports.add(port())
    https_port, jitr_port, iot_port, ordinary_port = sorted(ports)
    ca_id = fingerprint(directory, "root")
    device_id = fingerprint(directory, "device")
    device_arn = PREFIX + "cert/" + device_id
    event_topic = "$aws/events/certificates/registered/" + ca_id
    authority = f"127.0.0.1:{https_port}"
    actions = """DescribeEndpoint RegisterCACertificate UpdateCACertificate DescribeCACertificate
                 RegisterCertificateWithoutCA DescribeCertificate ListCertificatesByCA UpdateCertificate
                 CreatePolicy AttachPolicy DeleteCertificate Publish CreateProvisioningTemplate
                 DescribeProvisioningTemplate DescribeThing ListThingPrincipals""".split()
    access, secret = "MQXJITRLOCAL", secrets.token_urlsafe(32)
    limited_secret = secrets.token_urlsafe(32)
    write_json(directory / "iot.json", {
        "bind": authority, "endpoint_address": authority, "region": REGION, "account": ACCOUNT,
        "certfile": "server.pem", "keyfile": "server.key",
        "fleet_provisioning": {"roles": {ROLE: {"thing_name_prefix": "meter-", "policies": ["jitp-connect"]}}},
        "credentials": [{"access_key": access, "secret_key": secret, "allow": [
            {"action": "iot:" + action, "resource": "*"} for action in actions
        ] + [{"action": "iam:PassRole", "resource": ROLE}]},
                        {"access_key": "MQXCAADMIN", "secret_key": limited_secret,
                         "allow": [{"action": "iot:UpdateCACertificate", "resource": PREFIX + "cacert/" + ca_id}]}],
    })
    listener = {"host": "127.0.0.1", "cafile": "root.pem", "certfile": "server.pem", "keyfile": "server.key",
                "require_certificate": True}
    write_json(directory / "broker.json", {
        "aws_iot_config": "iot.json", "persistence": True, "persistence_location": str(directory),
        "auto_recover": False, "sys_interval": 0, "listeners": [
            dict(listener, port=jitr_port, aws_iot_certificate=True,
                 aws_iot_jitr={"sni": "localhost", "ca_certificate_id": ca_id}),
            dict(listener, port=iot_port, aws_iot_certificate=True),
            dict(listener, port=ordinary_port, listener_allow_anonymous=True),
        ],
    })
    options = {"endpoint_url": "https://" + authority, "region_name": REGION, "verify": str(directory / "root.pem"),
               "config": Config(retries={"max_attempts": 0}, connect_timeout=1, read_timeout=8, proxies={})}
    session = boto3.Session(aws_access_key_id=access, aws_secret_access_key=secret)
    control, data = (session.client(service, **options) for service in ("iot", "iot-data"))
    limited = boto3.Session(aws_access_key_id="MQXCAADMIN", aws_secret_access_key=limited_secret).client("iot", **options)

    def description(id):
        return control.describe_certificate(certificateId=id)["certificateDescription"]

    def unknown(id=device_id):
        denied(lambda: description(id), 404)

    with broker(directory, control):
        first_contact(directory, jitr_port, "device")
        unknown()
        ca_args = {"caCertificate": pem(directory, "root"), "certificateMode": "SNI_ONLY", "setAsActive": True}
        denied(lambda: control.register_ca_certificate(**ca_args, allowAutoRegistration=True,
                                                         registrationConfig={"templateBody": "{}"}), 400)
        assert control.register_ca_certificate(**ca_args)["certificateId"] == ca_id
        first_contact(directory, jitr_port, "device")
        unknown()
        alternate = control.register_ca_certificate(caCertificate=pem(directory, "alternate"), setAsActive=True,
                                                    certificateMode="SNI_ONLY", allowAutoRegistration=True)
        assert alternate["certificateId"] != ca_id
        first_contact(directory, jitr_port, "device")
        unknown()
        denied(lambda: control.update_ca_certificate(certificateId=ca_id,
                                                       newAutoRegistrationStatus="ENABLE",
                                                       registrationConfig={"templateName": "malformed name!"}), 400)
        assert control.describe_ca_certificate(certificateId=ca_id)["certificateDescription"]["autoRegistrationStatus"] == "DISABLE"
        control.update_ca_certificate(certificateId=ca_id, newAutoRegistrationStatus="ENABLE", newStatus="INACTIVE")
        first_contact(directory, jitr_port, "device")
        unknown()
        control.update_ca_certificate(certificateId=ca_id, newStatus="ACTIVE")
        assert control.describe_ca_certificate(certificateId=ca_id)["certificateDescription"]["autoRegistrationStatus"] == "ENABLE"
        first_contact(directory, jitr_port, "device", "other.localhost")
        first_contact(directory, jitr_port, "device", None)
        first_contact(directory, jitr_port, "alternate-chain")
        unknown()
        # A verified certificate from a trusted intermediate is not signed by the pinned CA.
        with connection(directory, ordinary_port, "indirect", "ordinary") as (_, code, _, _):
            assert code == 0
        first_contact(directory, jitr_port, "indirect")
        unknown(indirect_id)
        with connection(directory, iot_port, "device", "device") as (_, code, _, _):
            assert code != 0
        with connection(directory, ordinary_port, "device", "ordinary") as (_, code, _, _):
            assert code == 0
        unknown()

        observer = control.register_certificate_without_ca(certificatePem=pem(directory, "observer"), status="ACTIVE")
        make_policy(control, "jit-audit", [("Connect", "client/auditor"),
                                           ("Subscribe", "topicfilter/" + event_topic), ("Receive", "topic/" + event_topic)])
        make_policy(control, "jit-device", [("Connect", "client/device"),
                                            ("Subscribe", "topicfilter/" + TELEMETRY), ("Receive", "topic/" + TELEMETRY)])
        control.attach_policy(policyName="jit-audit", target=observer["certificateArn"])
        with connection(directory, iot_port, "observer", "auditor") as (client, code, subacks, events):
            assert code == 0
            client.subscribe(event_topic, qos=1)
            assert subacks.get(timeout=5) == [1]
            denied(lambda: data.publish(topic=event_topic, payload=b"forged", qos=1), 403)
            now = time.time()
            first_contact(directory, jitr_port, "device")
            record = description(device_id)
            assert record["status"] == "PENDING_ACTIVATION" and record["caCertificateId"] == ca_id
            assert record["certificateMode"] == "SNI_ONLY"
            topic, body, retained = events.get(timeout=5)
            assert topic == event_topic and not retained
            event = json.loads(body)
            assert event == {"certificateId": device_id, "caCertificateId": ca_id, "awsAccountId": ACCOUNT,
                             "certificateStatus": "PENDING_ACTIVATION", "timestamp": event["timestamp"],
                             "certificateRegistrationTimestamp": str(event["timestamp"])}
            assert now - 2 <= event["timestamp"] / 1000 <= time.time() + 2
            first_contact(directory, jitr_port, "device")
            assert description(device_id)["customerVersion"] == record["customerVersion"]
            assert [c["certificateId"] for c in control.list_certificates_by_ca(caCertificateId=ca_id)["certificates"]] == [device_id]
            assert_quiet(events)

        control.update_certificate(certificateId=device_id, newStatus="ACTIVE")
        with connection(directory, jitr_port, "device", "device") as (_, code, _, _):
            assert code != 0, "activation alone does not confer MQTT access"
        control.attach_policy(policyName="jit-device", target=device_arn)
        first_contact(directory, jitr_port, "second")
        assert description(second_id)["status"] == "PENDING_ACTIVATION"
        control.attach_policy(policyName="jit-device", target=PREFIX + "cert/" + second_id)
        first_contact(directory, jitr_port, "second")
        control.update_ca_certificate(certificateId=ca_id, newAutoRegistrationStatus="DISABLE")

    with broker(directory, control):
        assert description(second_id)["status"] == "PENDING_ACTIVATION"
        assert description(device_id)["status"] == "ACTIVE"
        assert control.describe_ca_certificate(certificateId=ca_id)["certificateDescription"]["autoRegistrationStatus"] == "DISABLE"
        with connection(directory, jitr_port, "device", "device") as (client, code, subscriptions, packets):
            assert code == 0
            client.subscribe(TELEMETRY, qos=1)
            assert subscriptions.get(timeout=5) == [1]
            data.publish(topic=TELEMETRY, qos=1, payload=b"explicit activation and policy")
            assert packets.get(timeout=5) == (TELEMETRY, b"explicit activation and policy", False)
        thing_id = exercise_jitp(directory, control, limited, jitr_port, ca_id, data)
    with broker(directory, control):
        assert control.describe_thing(thingName="meter-named")["thingId"] == thing_id
        with connection(directory, jitr_port, "meter-inline", "meter-inline") as (_, code, _, _):
            assert code == 0
        assert "registrationConfig" in control.describe_ca_certificate(certificateId=ca_id)
        control.update_ca_certificate(certificateId=ca_id, removeAutoRegistration=True)
        ca = control.describe_ca_certificate(certificateId=ca_id)
        assert "registrationConfig" not in ca and ca["certificateDescription"]["autoRegistrationStatus"] == "DISABLE"
    print("JITP: named/inline templates, authorized CA role, constrained CN, active MQTT device and persistence")
    print("JITR: exact pinned issuer, direct mTLS, private pending registration event, explicit activation and restart")


if __name__ == "__main__":
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="mqx-jitr-sdk-") as directory:
            run(Path(directory))
    finally:
        os.umask(old_umask)
