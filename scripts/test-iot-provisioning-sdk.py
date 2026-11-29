#!/usr/bin/env python3
"""Fleet Provisioning through real boto3 HTTPS and paho MQTT/TLS, only on loopback."""

import contextlib
import hashlib
import json
import os
import queue
import runpy
import secrets
import ssl
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

import boto3
import paho.mqtt.client as mqtt
from botocore.config import Config

helpers = runpy.run_path(Path(__file__).with_name("test-iot-sdk.py"))
REGION, ACCOUNT = helpers["REGION"], helpers["ACCOUNT"]
port, write_json, broker, denied = (helpers[n] for n in ("port", "write_json", "broker", "denied"))
PREFIX = f"arn:aws:iot:{REGION}:{ACCOUNT}:"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/local-enrollment"
FUNCTION = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fleet-local-signer"
SIGNER_KEY = "MQXFLEETLAMBDALOCAL"
CREATE = "$aws/certificates/create/json"
CSR = "$aws/certificates/create-from-csr/cbor"
REGISTER = "$aws/provisioning-templates/factory/provision/"

class Signer(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.put((unquote(self.path), self.headers["Authorization"], request))
        try:
            status, headers, body = self.server.responses.get_nowait()
        except queue.Empty:
            status, headers, body = 502, {}, {}
        encoded = json.dumps(body).encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@contextlib.contextmanager
def serve_signer(signer, directory):
    signer.requests, signer.responses = queue.Queue(), queue.Queue()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "server.pem", directory / "server.key")
    signer.socket = tls.wrap_socket(signer.socket, server_side=True)
    worker = threading.Thread(target=signer.serve_forever, kwargs={"poll_interval": 0.05})
    worker.start()
    try:
        yield
    finally:
        signer.shutdown()
        worker.join()


def signer_request(signer, csr, principal):
    path, authorization, request = signer.requests.get(timeout=5)
    assert path == f"/2015-03-31/functions/{FUNCTION}/invocations"
    assert authorization.startswith(f"AWS4-HMAC-SHA256 Credential={SIGNER_KEY}/")
    assert f"/{REGION}/lambda/aws4_request" in authorization
    assert request == {"certificateSigningRequest": csr, "principalId": principal, "clientId": "mqx-bootstrap-c"}



def openssl(directory, *args):
    return subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True).stdout


def certificate(directory, name, extension):
    openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
    (directory / f"{name}.ext").write_text("basicConstraints=critical,CA:FALSE\n" + extension)
    openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-CAcreateserial", "-days", "1", "-extfile", f"{name}.ext", "-out", f"{name}.pem")


def save_pair(directory, name, certificate_pem, private_key):
    (directory / f"{name}.pem").write_text(certificate_pem)
    with (directory / f"{name}.key").open("x") as f:
        f.write(private_key)
    (directory / f"{name}.key").chmod(0o600)


@contextlib.contextmanager
def connection(directory, mqtt_port, name, client_id, protocol=mqtt.MQTTv5):
    logins, subscriptions, messages = queue.Queue(), queue.Queue(), queue.Queue()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=protocol,
                         reconnect_on_failure=False)
    client.tls_set(str(directory / "root.pem"), str(directory / f"{name}.pem"), str(directory / f"{name}.key"))
    client.on_connect = lambda c, u, flags, reason, props: logins.put(reason.value)
    client.on_disconnect = lambda c, u, flags, reason, props: logins.put(None)
    client.on_subscribe = lambda c, u, mid, codes, props: subscriptions.put([code.value for code in codes])
    client.on_message = lambda c, u, msg: messages.put((msg.topic, msg.payload, msg.retain))
    options = {"clean_start": True} if protocol == mqtt.MQTTv5 else {}
    client.connect("localhost", mqtt_port, **options)
    client.loop_start()
    try:
        yield client, logins.get(timeout=5), subscriptions, messages
    finally:
        client.disconnect()
        client.loop_stop()


def subscribe(client, subscriptions, *topics):
    filters = [(f"{topic}/{suffix}", 1) for topic in topics for suffix in ("accepted", "rejected")]
    client.subscribe(filters)
    assert subscriptions.get(timeout=5) == [1] * len(filters)


def transact(client, messages, topic, value=None, *, accepted=True):
    is_cbor = topic.endswith("/cbor")
    body = b"" if value is None else cbor(value) if is_cbor else json.dumps(value).encode()
    client.publish(topic, body, qos=1)
    received, response, retained = messages.get(timeout=8)
    assert received == topic + ("/accepted" if accepted else "/rejected"), received
    assert not retained
    return read_cbor(response) if is_cbor else json.loads(response)


def cbor(value):
    if isinstance(value, dict):
        assert len(value) < 24
        return bytes([0xA0 + len(value)]) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    body = value.encode()
    length = len(body)
    head = bytes([0x60 + length]) if length < 24 else bytes([0x78, length]) if length < 256 else b"\x79" + length.to_bytes(2, "big")
    return head + body


def read_cbor(data):
    from io import BytesIO
    source = BytesIO(data)

    def value():
        code = source.read(1)[0]
        major, size = divmod(code, 32)
        if size >= 24:
            assert size <= 27
            size = int.from_bytes(source.read(1 << (size - 24)), "big")
        if major == 5:
            return {value(): value() for _ in range(size)}
        if major == 3:
            return source.read(size).decode()
        assert major == 0
        return size

    result = value()
    assert not source.read()
    return result


def template():
    return {
        "Parameters": {"Serial": {"Type": "String"}},
        "Resources": {
            "thing": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": {"Fn::Join": ["", ["factory-", {"Ref": "Serial"}]]},
                "ThingGroups": ["manufacturing"], "AttributePayload": {"serial": {"Ref": "Serial"}},
            }},
            "certificate": {"Type": "AWS::IoT::Certificate", "Properties": {
                "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE",
                "ThingPrincipalType": "EXCLUSIVE_THING",
            }},
            "policy": {"Type": "AWS::IoT::Policy", "Properties": {"PolicyName": "factory-connect"}},
        },
        "DeviceConfiguration": {"serial": {"Ref": "Serial"}},
    }


def setup(directory, signer_port):
    openssl(directory, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-days", "2", "-subj", "/CN=MQX fleet local CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", "root.key", "-out", "root.pem")
    certificate(directory, "server", "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    certificate(directory, "static", "extendedKeyUsage=clientAuth\n")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert((directory / "static.pem").read_text())).hexdigest()
    https_port, mqtt_port = port(), port()
    while mqtt_port == https_port:
        mqtt_port = port()
    authority = f"127.0.0.1:{https_port}"
    actions = """DescribeEndpoint CreateProvisioningTemplate CreateProvisioningTemplateVersion
                 ListProvisioningTemplates ListProvisioningTemplateVersions DeleteProvisioningTemplateVersion
                 UpdateProvisioningTemplate DescribeProvisioningTemplate DescribeProvisioningTemplateVersion
                 DeleteProvisioningTemplate RegisterThing RegisterCertificateWithoutCA ListCertificates
                 CreateKeysAndCertificate CreateCertificateFromCsr CreateCertificateProvider
                 DescribeCertificate UpdateCertificate CreateThingGroup CreatePolicy
                 DescribeThing ListThingPrincipals ListThingGroupsForThing ListTagsForResource Publish""".split()
    access, secret = "MQXFLEETLOCAL", secrets.token_urlsafe(32)
    claim_access, claim_secret = "MQXTRUSTEDLOCAL", secrets.token_urlsafe(32)
    write_json(directory / "iot.json", {
        "bind": authority, "endpoint_address": authority, "region": REGION, "account": ACCOUNT,
        "certfile": "server.pem", "keyfile": "server.key", "ca": {"certfile": "root.pem", "keyfile": "root.key"},
        "certificate_provider_lambda": {
            "origin": f"https://127.0.0.1:{signer_port}", "ca_file": "root.pem",
            "credentials": {"access_key_id_env": "MQX_TEST_FLEET_LAMBDA_ID", "secret_access_key_env": "MQX_TEST_FLEET_LAMBDA_SECRET"},
            "bindings": [{"certificate_provider_name": "signer", "function_arn": FUNCTION, "issuer_ca_file": "root.pem"}],
        },
        "fleet_provisioning": {
            "roles": {ROLE: {"thing_name_prefix": "factory-", "policies": ["factory-connect"], "thing_groups": ["manufacturing"]}},
            "register_thing_role": ROLE, "claim_certificates": {fingerprint: ["factory"]},
        },
        "credentials": [
            {"access_key": access, "secret_key": secret, "allow": [
                {"action": "iot:" + action, "resource": "*"} for action in actions
            ] + [{"action": "iot:TagResource", "resource": "*"}, {"action": "iam:PassRole", "resource": ROLE}]},
            {"access_key": claim_access, "secret_key": claim_secret, "allow": [
                {"action": "iot:CreateProvisioningClaim", "resource": PREFIX + "provisioningtemplate/factory"},
                {"action": "iot:CreateProvisioningTemplate", "resource": "*"},
            ]},
        ],
    })
    write_json(directory / "broker.json", {
        "aws_iot_config": str(directory / "iot.json"), "persistence": True,
        "persistence_location": str(directory), "auto_recover": False, "sys_interval": 0,
        "listeners": [{"host": "127.0.0.1", "port": mqtt_port, "listener_allow_anonymous": False,
                       "cafile": str(directory / "root.pem"), "certfile": str(directory / "server.pem"),
                       "keyfile": str(directory / "server.key"), "require_certificate": True, "aws_iot_certificate": True}],
    })
    options = {"endpoint_url": "https://" + authority, "region_name": REGION, "verify": str(directory / "root.pem"),
               "config": Config(retries={"max_attempts": 0}, connect_timeout=1, read_timeout=8, proxies={})}
    session = boto3.Session(aws_access_key_id=access, aws_secret_access_key=secret)
    control = session.client("iot", **options)
    trusted = boto3.Session(aws_access_key_id=claim_access, aws_secret_access_key=claim_secret).client("iot", **options)
    return control, session.client("iot-data", **options), trusted, mqtt_port, fingerprint


def use_device(directory, mqtt_port, data, pair, name):
    with connection(directory, mqtt_port, pair, name) as (client, code, subscriptions, packets):
        assert code == 0, code
        client.subscribe("telemetry/loopback", qos=1)
        assert subscriptions.get(timeout=5) == [1]
        data.publish(topic="telemetry/loopback", qos=1, payload=b"native MQTT policy after enrollment")
        assert packets.get(timeout=5)[:2] == ("telemetry/loopback", b"native MQTT policy after enrollment")


def run(directory):
    with ThreadingHTTPServer(("127.0.0.1", 0), Signer) as signer:
        os.environ["MQX_TEST_FLEET_LAMBDA_ID"] = SIGNER_KEY
        os.environ["MQX_TEST_FLEET_LAMBDA_SECRET"] = secrets.token_urlsafe(32)
        clients = setup(directory, signer.server_port)
        with serve_signer(signer, directory):
            exercise(directory, signer, clients)


def exercise(directory, signer, clients):
    control, data, trusted, mqtt_port, fingerprint = clients
    document = template()
    with broker(directory, control):
        control.create_thing_group(thingGroupName="manufacturing")
        policy = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "iot:" + action, "Resource": PREFIX + resource}
            for action, resource in [("Connect", "client/${iot:Connection.Thing.ThingName}"),
                                     ("Subscribe", "topicfilter/telemetry/loopback"), ("Receive", "topic/telemetry/loopback")]
        ]}
        control.create_policy(policyName="factory-connect", policyDocument=json.dumps(policy))
        denied(lambda: trusted.create_provisioning_template(templateName="cannot-pass-role",
                 templateBody=json.dumps(document), provisioningRoleArn=ROLE, enabled=True), 403)
        created = control.create_provisioning_template(templateName="factory", templateBody=json.dumps(document),
                                                       provisioningRoleArn=ROLE, enabled=False, tags=[{"Key": "stage", "Value": "test"}])
        assert created["defaultVersionId"] == 1
        assert control.list_tags_for_resource(resourceArn=created["templateArn"])["tags"] == [{"Key": "stage", "Value": "test"}]
        denied(lambda: trusted.create_provisioning_claim(templateName="factory"), 403)
        version = control.create_provisioning_template_version(templateName="factory", templateBody=json.dumps(document), setAsDefault=True)
        assert version["isDefaultVersion"] and version["versionId"] == 2
        assert control.describe_provisioning_template_version(templateName="factory", versionId=2)["isDefaultVersion"]
        control.delete_provisioning_template_version(templateName="factory", versionId=1)
        assert control.list_provisioning_template_versions(templateName="factory")["versions"][0]["versionId"] == 2
        control.update_provisioning_template(templateName="factory", enabled=True)
        denied(lambda: trusted.create_provisioning_claim(templateName="other"), 403)
        claim = trusted.create_provisioning_claim(templateName="factory")
        assert 0 < (claim["expiration"] - datetime.now(timezone.utc)).total_seconds() <= 300
        assert claim["certificateId"] not in [c["certificateId"] for c in control.list_certificates()["certificates"]]
        save_pair(directory, "trusted", claim["certificatePem"], claim["keyPair"]["PrivateKey"])
        static = control.register_certificate_without_ca(certificatePem=(directory / "static.pem").read_text(), status="ACTIVE")
        assert static["certificateId"] == fingerprint
        with connection(directory, mqtt_port, "trusted", "factory-victim") as (_, code, _, _):
            assert code != 0
        with connection(directory, mqtt_port, "trusted", "mqx-bootstrap-a") as (client, code, subscriptions, packets), \
             connection(directory, mqtt_port, "trusted", "mqx-bootstrap-b") as (observer, observer_code, observer_subs, observed):
            assert code == observer_code == 0
            subscribe(client, subscriptions, CREATE, REGISTER + "json")
            subscribe(observer, observer_subs, CREATE, REGISTER + "json")
            client.subscribe("telemetry/loopback", qos=1)
            assert subscriptions.get(timeout=5) == [0x87]
            issued = transact(client, packets, CREATE)
            token = issued["certificateOwnershipToken"]
            assert control.describe_certificate(certificateId=issued["certificateId"])["certificateDescription"]["status"] == "PENDING_ACTIVATION"
            denied(lambda: control.update_certificate(certificateId=issued["certificateId"], newStatus="ACTIVE"), 406)
            try:
                observed.get(timeout=0.2)
            except queue.Empty:
                pass
            else:
                raise AssertionError("another MQTT connection using the same cert got a fleet response")
            payload = {"certificateOwnershipToken": token, "parameters": {"Serial": "generated"}}
            denied_reply = transact(observer, observed, REGISTER + "json", payload, accepted=False)
            assert denied_reply["statusCode"] == 403
            response = transact(client, packets, REGISTER + "json", payload)
            assert response == {"thingName": "factory-generated", "deviceConfiguration": {"serial": "generated"}}
            assert transact(client, packets, REGISTER + "json", payload, accepted=False)["statusCode"] == 403
            save_pair(directory, "generated", issued["certificatePem"], issued["privateKey"])
        use_device(directory, mqtt_port, data, "generated", "factory-generated")
        openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/CN=csr-device", "-keyout", "csr.key", "-out", "csr.csr")
        csr = (directory / "csr.csr").read_text()
        (directory / "device.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        openssl(directory, "x509", "-req", "-in", "csr.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial",
                "-days", "1", "-extfile", "device.ext", "-out", "provider-issued.pem")
        leaf = (directory / "provider-issued.pem").read_text()
        control.create_certificate_provider(certificateProviderName="signer", lambdaFunctionArn=FUNCTION,
                                            accountDefaultForOperations=["CreateCertificateFromCsr"])
        # The similarly named REST operation is still signed by the local CA.
        assert control.create_certificate_from_csr(certificateSigningRequest=csr)["certificatePem"] != leaf
        signer.responses.put((200, {}, {"certificatePem": leaf}))
        with connection(directory, mqtt_port, "static", "mqx-bootstrap-c", mqtt.MQTTv311) as (client, code, subscriptions, packets):
            assert code == 0, code
            subscribe(client, subscriptions, CSR, REGISTER + "cbor")
            csr_cert = transact(client, packets, CSR, {"certificateSigningRequest": csr})
            assert csr_cert["certificatePem"] == leaf and "privateKey" not in csr_cert
            signer_request(signer, csr, fingerprint)
            (directory / "csr.pem").write_text(csr_cert["certificatePem"])
            assert transact(client, packets, REGISTER + "cbor", {
                "certificateOwnershipToken": csr_cert["certificateOwnershipToken"], "parameters": {"Serial": "csr"},
            })["thingName"] == "factory-csr"
            openssl(directory, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=csr-device", "-keyout", "other.key", "-out", "other.csr")
            other = (directory / "other.csr").read_text()
            for status, headers in [(200, {}), (200, {"x-amz-function-error": "Unhandled"}), (502, {})]:
                signer.responses.put((status, headers, {"certificatePem": leaf}))
                rejected = transact(client, packets, CSR, {"certificateSigningRequest": other}, accepted=False)
                assert rejected["statusCode"] >= 400 and "certificateOwnershipToken" not in rejected
                signer_request(signer, other, fingerprint)
        use_device(directory, mqtt_port, data, "csr", "factory-csr")
        pending_cert = control.create_keys_and_certificate(setAsActive=False)
        rest = template()
        rest["Resources"]["certificate"]["Properties"]["CertificateId"] = pending_cert["certificateId"]
        rest_registration = control.register_thing(templateBody=json.dumps(rest), parameters={"Serial": "rest"})
        assert rest_registration["resourceArns"]["thing"] == PREFIX + "thing/factory-rest"
        denied(lambda: control.register_thing(templateBody=json.dumps(rest), parameters={"Serial": "rest"}), 409)
        with connection(directory, mqtt_port, "trusted", "mqx-bootstrap-restart") as (client, code, subscriptions, packets):
            assert code == 0
            subscribe(client, subscriptions, CREATE)
            orphan = transact(client, packets, CREATE)
    for path in [directory / "broker.log", *directory.glob("*.db*")]:
        content = path.read_bytes()
        assert token.encode() not in content and orphan["certificateOwnershipToken"].encode() not in content
        assert b"PRIVATE KEY" not in content
    with broker(directory, control):
        assert control.describe_provisioning_template(templateName="factory")["defaultVersionId"] == 2
        assert control.list_provisioning_templates()["templates"][0]["templateName"] == "factory"
        assert control.describe_thing(thingName="factory-generated")["attributes"] == {"serial": "generated"}
        assert control.list_thing_principals(thingName="factory-generated")["principals"] == [PREFIX + "cert/" + issued["certificateId"]]
        use_device(directory, mqtt_port, data, "generated", "factory-generated")
        with connection(directory, mqtt_port, "trusted", "mqx-bootstrap-restart") as (client, code, subscriptions, packets):
            assert code == 0
            subscribe(client, subscriptions, REGISTER + "json")
            assert transact(client, packets, REGISTER + "json", {
                "certificateOwnershipToken": orphan["certificateOwnershipToken"], "parameters": {"Serial": "stale"},
            }, accepted=False)["statusCode"] == 403
        control.delete_provisioning_template(templateName="factory")
        denied(lambda: control.describe_provisioning_template(templateName="factory"), 404)
    print("Fleet Provisioning: local TLS, trusted-user claim, static claim, JSON/CBOR, CSR, replay rejection and restart")


if __name__ == "__main__":
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="mqx-fleet-sdk-") as directory:
            run(Path(directory))
    finally:
        os.umask(old_umask)
