#!/usr/bin/env python3
"""Exercise KMS-protected broker storage using only a loopback TLS KMS fixture."""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import queue
import secrets
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
import paho.mqtt.client as mqtt

BINARY = Path(os.environ.get('MQEXTENDED_BIN', 'target/debug/mqextended')).resolve()
REGION = 'us-east-1'
ARN = 'arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef'


class KMS(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            assert self.path == '/'
            raw = self.rfile.read(int(self.headers['Content-Length']))
            assert self.headers['Content-Type'] == 'application/x-amz-json-1.1'
            auth = self.headers['Authorization']
            fields = dict(item.strip().split('=', 1) for item in auth.removeprefix('AWS4-HMAC-SHA256 ').split(','))
            signed = fields['SignedHeaders'].split(';')
            assert {'content-type', 'host', 'x-amz-date', 'x-amz-target'} <= set(signed)
            credentials = self.server.creds
            date = self.headers['X-Amz-Date']
            assert fields['Credential'] == f'{credentials.access_key}/{date[:8]}/{REGION}/kms/aws4_request'
            req = AWSRequest(method='POST', url=f'https://{self.headers["Host"]}/', data=raw,
                             headers={key: self.headers[key] for key in signed})
            req.context['timestamp'] = date
            signer = SigV4Auth(credentials, 'kms', REGION)
            calculated = signer.signature(signer.string_to_sign(req, signer.canonical_request(req)), req)
            assert hmac.compare_digest(calculated, fields['Signature'])
            request = json.loads(raw)
            assert request['KeyId'] == ARN
            store = request['EncryptionContext']['store']
            assert request['EncryptionContext'] == {'purpose': 'mqextended-storage-at-rest-v1', 'store': store}
            target = self.headers['X-Amz-Target']
            self.server.calls.append((target, store))
            if target == 'TrentService.GenerateDataKey':
                assert request['KeySpec'] == 'AES_256'
                wrapped = base64.b64encode(secrets.token_bytes(80)).decode()
                key = secrets.token_bytes(32)
                self.server.keys[wrapped] = (store, key)
                result = {'KeyId': ARN, 'Plaintext': base64.b64encode(key).decode(), 'CiphertextBlob': wrapped}
            else:
                assert target == 'TrentService.Decrypt' and request['EncryptionAlgorithm'] == 'SYMMETRIC_DEFAULT'
                owner, key = self.server.keys[request['CiphertextBlob']]
                assert owner == store
                if self.server.deny:
                    self.send_error(403)
                    return
                result = {'KeyId': ARN, 'Plaintext': base64.b64encode(key).decode(), 'EncryptionAlgorithm': 'SYMMETRIC_DEFAULT'}
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-amz-json-1.1')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as error:
            self.server.errors.append(error)
            self.send_error(400)

    def log_message(self, *args):
        pass


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def broker(work, env):
    with (work / 'server.log').open('a') as log:
        process = subprocess.Popen([BINARY, '-c', 'broker.json'], cwd=work, env=env, stdout=log, stderr=log)
        try:
            yield process
        finally:
            process.terminate()
            try:
                rc = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if rc != 0:
                raise AssertionError((work / 'server.log').read_text())


def mqtt_session(process, listen, topic, payload, publish):
    end = time.monotonic() + 20
    while time.monotonic() < end and process.poll() is None:
        ready, received = queue.Queue(), queue.Queue()
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv311)
        client.on_connect = lambda c, u, flags, rc, props: ready.put(rc.value)
        client.on_message = lambda c, u, msg: received.put((msg.topic, msg.payload, msg.retain))
        try:
            client.connect('127.0.0.1', listen, 10)
        except OSError:
            time.sleep(.05)
            continue
        client.loop_start()
        try:
            try:
                ok = ready.get(timeout=1) == 0
            except queue.Empty:
                ok = False
            if ok:
                if publish:
                    ack = client.publish(topic, payload, qos=1, retain=True)
                    ack.wait_for_publish(timeout=5)
                    assert ack.is_published()
                else:
                    client.subscribe(topic, qos=1)
                    assert received.get(timeout=5) == (topic, payload, True)
                return
        finally:
            client.disconnect()
            client.loop_stop()
        time.sleep(.05)
    raise AssertionError('broker did not serve MQTT')


def exercise(root, server, cluster):
    name = 'raft' if cluster else 'standalone'
    work = root / name
    work.mkdir()
    data = work / 'data'
    data.mkdir(mode=0o700)
    envelope = root / 'keys' / (name + '.json')
    listen = port()
    config = {'allow_anonymous': True, 'listeners': [{'host': '127.0.0.1', 'port': listen}], 'sys_interval': 0,
              'storage_kms': {'key_arn': ARN, 'region': REGION, 'origin': f'https://127.0.0.1:{server.server_port}',
                              'envelope_file': str(envelope), 'ca_file': str(root / 'ca.pem'),
                              'credentials': {'access_key_id_env': 'MQX_TEST_ACCESS', 'secret_access_key_env': 'MQX_TEST_SECRET'}}}
    if cluster:
        peer_port = port()
        while peer_port == listen:
            peer_port = port()
        peer = f'127.0.0.1:{peer_port}'
        config.update(auto_recover=False, cluster={'node_id': 1, 'bind': peer, 'peers': {'1': peer}, 'data_dir': str(data),
                                                   'state_format': 2, 'storage_reserve': 0, 'insecure_plaintext': True})
    else:
        config.update(persistence=True, persistence_location=str(data))
    path = work / 'broker.json'
    path.write_text(json.dumps(config))
    env = {**os.environ, 'MQX_TEST_ACCESS': server.creds.access_key, 'MQX_TEST_SECRET': server.creds.secret_key,
           'TOKIO_WORKER_THREADS': '2'}
    env.pop('MOSQUITTO_PERSISTENCE_LOCATION', None)
    calls = len(server.calls)
    invalid = {**config, **({'auto_recover': True} if cluster else {'persistence': False})}
    bad_path = work / 'invalid.json'
    bad_path.write_text(json.dumps(invalid))
    assert subprocess.run([BINARY, '--test-config', '-c', str(bad_path)], env=env, capture_output=True).returncode != 0
    subprocess.run([BINARY, '--test-config', '-c', str(path)], check=True, env=env)
    assert len(server.calls) == calls
    topic = 'kms/private/' + secrets.token_hex(12)
    payload = b'sensitive-retained-payload:' + secrets.token_hex(48).encode()
    with broker(work, env) as p:
        mqtt_session(p, listen, topic, payload, True)
        if not cluster:
            # Publish is acknowledged but there has been no autosave or shutdown.
            # The storage mode must already be durable across an abrupt stop.
            assert (data / 'mosquitto.db.mqx').is_file()
        else:
            other = work / 'other-data'
            changed = {**config, 'cluster': {**config['cluster'], 'data_dir': str(other)}}
            path.write_text(json.dumps(changed))
            p.send_signal(signal.SIGHUP)
            end = time.monotonic() + 5
            while 'Changing storage_kms or its persistence path requires a restart' not in (work / 'server.log').read_text():
                if time.monotonic() >= end:
                    raise AssertionError((work / 'server.log').read_text())
                time.sleep(.05)
            assert not other.exists()
            path.write_text(json.dumps(config))
    assert envelope.is_file() and envelope.stat().st_mode & 0o777 == 0o600
    wrapped = json.loads(envelope.read_bytes())['ciphertext_blob']
    owner, material = server.keys[wrapped]
    files = [p for p in data.rglob('*') if p.is_file()]
    assert files
    for p in files + [envelope, work / 'server.log']:
        body = p.read_bytes()
        assert all(s not in body for s in [topic.encode(), payload, material, base64.b64encode(material)]), p
    with broker(work, env) as p:
        mqtt_session(p, listen, topic, payload, False)
    assert [a for a, store in server.calls if store == str(envelope)] == ['TrentService.GenerateDataKey', 'TrentService.Decrypt']
    def refused():
        result = subprocess.run([BINARY, '-c', str(path)], cwd=work, env=env, timeout=12, capture_output=True)
        assert result.returncode != 0
    def image():
        return {p.relative_to(data): hashlib.sha256(p.read_bytes()).digest() for p in data.rglob('*') if p.is_file()}
    before = image()
    server.deny = True
    refused()
    server.deny = False
    assert before == image()
    server.keys[wrapped] = (owner, secrets.token_bytes(32))
    refused()
    server.keys[wrapped] = (owner, material)
    assert before == image()
    saved = envelope.read_bytes()
    envelope.unlink()
    count = len(server.calls)
    refused()
    assert not envelope.exists() and len(server.calls) == count and image() == before
    envelope.write_bytes(saved)
    envelope.chmod(0o600)
    del config['storage_kms']
    path.write_text(json.dumps(config))
    refused()
    assert image() == before
    print(f'{name}: signed GenerateDataKey/Decrypt, ciphertext at rest, retained replay, denied/wrong/missing key and downgrade refusal')


def main():
    with tempfile.TemporaryDirectory(prefix='mqx-kms-') as path:
        root = Path(path)
        (root / 'keys').mkdir(mode=0o700)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE',
                        '-keyout', 'ca.key', '-out', 'ca.pem'], cwd=root, check=True, capture_output=True)
        with ThreadingHTTPServer(('127.0.0.1', 0), KMS) as server:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(root / 'ca.pem', root / 'ca.key')
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            server.keys, server.calls, server.errors, server.deny = {}, [], [], False
            server.creds = Credentials('MQXTESTKMSACCESS', secrets.token_urlsafe(32))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for cluster in (False, True):
                    exercise(root, server, cluster)
            finally:
                server.shutdown()
                thread.join()
                if server.errors:
                    raise server.errors[0]


if __name__ == '__main__':
    os.umask(0o077)
    main()
