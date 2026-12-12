#!/usr/bin/env python3
"""Two independent MQTT processes and one disposable PostgreSQL database."""
import contextlib
import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

BINARY = Path(os.environ.get('MQEXTENDED_BIN', 'target/debug/mqextended')).resolve()
PG = Path(os.environ['MOSQUITTO_AUTH_PLUG_POSTGRES'])


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def read(sock, size):
    result = b''
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        assert chunk, (size, result)
        result += chunk
    return result


def field(value):
    return len(value).to_bytes(2, 'big') + value


def send(sock, kind, data=b''):
    assert len(data) < 128
    sock.sendall(bytes([kind, len(data)]) + data)


def connect(addr, name, *, resume=False, clean=False, will=False):
    sock = socket.create_connection(('127.0.0.1', addr), timeout=12)
    body = field(b'MQTT') + bytes([4, 2 * clean + 12 * will, 0, 60]) + field(name)
    if will:
        body += field(b'loss') + field(b'offline')
    send(sock, 0x10, body)
    assert read(sock, 4) == bytes([32, 2, resume, 0])
    return sock


def subscribe(sock, topic):
    send(sock, 0x82, b'\x00\x01' + field(topic) + b'\x01')
    assert read(sock, 5) == b'\x90\x03\x00\x01\x01'


def publish(sock, topic, value, retain=False):
    send(sock, 0x32 + retain, field(topic) + b'\x00\x01' + value)
    assert read(sock, 4) == b'\x40\x02\x00\x01'


def delivery(sock, topic, *, retained=False, qos=1):
    kind, length = read(sock, 2)
    assert kind == 0x30 + qos * 2 + retained, hex(kind)
    body = read(sock, length)
    expected = field(topic)
    assert body.startswith(expected), body
    if qos:
        send(sock, 0x40, body[len(expected):len(expected) + 2])
    return body[len(expected) + qos * 2:]


def receive(sock, topic, payload, **options):
    actual = delivery(sock, topic, **options)
    assert actual == payload, (actual, payload)


def concurrent_writers(a, b):
    with connect(a, b'left', clean=True) as left, connect(b, b'right', clean=True) as right:
        subscribe(left, b'order')
        subscribe(right, b'order')
        with connect(a, b'p1', clean=True) as first, connect(b, b'p2', clean=True) as second:
            # Send both before waiting for either PUBACK. The choice of winner
            # is free, but both subscribers must see the same commit order.
            send(first, 0x32, field(b'order') + b'\x00\x01one')
            send(second, 0x32, field(b'order') + b'\x00\x01two')
            for publisher in (first, second):
                assert read(publisher, 4) == b'\x40\x02\x00\x01'
            seen = [delivery(left, b'order') for _ in range(2)]
            assert sorted(seen) == [b'one', b'two'], seen
            assert [delivery(right, b'order') for _ in range(2)] == seen


def request(addr, path):
    client = http.client.HTTPConnection('127.0.0.1', addr, timeout=2)
    try:
        client.request('GET', path)
        response = client.getresponse()
        assert response.status == 200, response.status
        return response.read().decode()
    finally:
        client.close()


@contextlib.contextmanager
def server(root, node, duplicate=False):
    mqtt, api = port(), port()
    while api == mqtt:
        api = port()
    config = root / f'node-{mqtt}.json'
    config.write_text(json.dumps({
        'allow_anonymous': True,
        'listeners': [{'host': '127.0.0.1', 'port': mqtt},
                      {'host': '127.0.0.1', 'port': api, 'protocol': 'http_api'}],
        'shared_database': {'node_id': node, 'connection_file': str(root / 'pg')},
    }))
    cmd = [BINARY, '-c', config]
    subprocess.run([*cmd, '--test-config'], check=True, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(cmd, cwd=root, stdout=log, stderr=log)
        try:
            if duplicate:
                assert proc.wait(timeout=8) != 0
                log.seek(0)
                assert b'node_id already in use' in log.read()
            else:
                end = time.monotonic() + 12
                while True:
                    assert proc.poll() is None and time.monotonic() < end, 'no broker readiness'
                    try:
                        status = json.loads(request(api, '/api/v1/mqx/cluster'))
                        assert status['mode'] == 'shared_database' and status['node_id'] == node
                        assert status['connected'] and status['applied_index'] > 0
                        request(api, '/api/v1/mqx/ready')
                        metrics = request(api, '/metrics')
                        assert 'mqx_db_connected 1\n' in metrics and 'mqx_raft_' not in metrics
                        break
                    except (OSError, http.client.HTTPException):
                        time.sleep(.03)
            yield mqtt, proc
            if proc.poll() is None:
                proc.terminate()
                assert proc.wait(timeout=10) == 0
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors='replace'))
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


@contextlib.contextmanager
def postgres(root):
    data = root / 'data'
    if not data.exists():
        subprocess.run([PG / 'initdb', '-D', data, '-U', 'mqx', '--no-locale', '-E', 'UTF8',
                        '--auth-local=trust', '--auth-host=reject'], check=True, stdout=subprocess.DEVNULL)
    pg = subprocess.Popen([PG / 'postgres', '-D', data, '-k', root, '-h', ''], stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while subprocess.run([PG / 'pg_isready', '-q', '-h', root, '-d', 'postgres', '-U', 'mqx']).returncode:
            assert pg.poll() is None and time.monotonic() < deadline, 'PostgreSQL startup failed'
            time.sleep(.05)
        yield pg
    finally:
        if pg.poll() is None:
            pg.terminate()
            pg.wait(timeout=10)


def checkpoint(root):
    return int(subprocess.check_output([
        PG / 'psql', '-h', root, '-U', 'mqx', '-d', 'postgres', '-XAt',
        '-c', 'SELECT snapshot_pos FROM mqextended.head WHERE snapshot IS NOT NULL',
    ]))


def exercise(root):
    (root / 'pg').write_text(f'host={root} user=mqx dbname=postgres sslmode=disable\n')
    with postgres(root) as pg:
        with server(root, 1) as (a, first), server(root, 2) as (b, _):
            with server(root, 1, duplicate=True):
                pass
            concurrent_writers(a, b)
            with connect(a, b'device') as sub, connect(b, b'writer') as pub:
                subscribe(sub, b'data')
                publish(pub, b'data', b'live')
                receive(sub, b'data', b'live')
                with connect(b, b'device', resume=True) as replacement:
                    assert not sub.recv(1), 'old owner still serving'
                    send(replacement, 0xe0)
                    assert not replacement.recv(1)
                publish(pub, b'data', b'offline')
                with connect(a, b'device', resume=True) as resumed:
                    receive(resumed, b'data', b'offline')
                    send(pub, 0x34, field(b'data') + b'\x00\x02qos2')
                    assert read(pub, 4) == b'\x50\x02\x00\x02'
                    with connect(a, b'writer', resume=True) as moved:
                        send(moved, 0x62, b'\x00\x02')
                        assert read(moved, 4) == b'\x70\x02\x00\x02'
                        receive(resumed, b'data', b'qos2')
                        publish(moved, b'retained', b'committed', retain=True)
            with connect(b, b'watch', clean=True) as watch, connect(a, b'sensor', will=True) as sensor:
                subscribe(watch, b'loss')
                send(sensor, 0x30, field(b'loss') + b'remote')
                receive(watch, b'loss', b'remote', qos=0)
                first.kill()
                first.wait(timeout=5)
                receive(watch, b'loss', b'offline')
                send(watch, 0xc0)
                assert read(watch, 2) == b'\xd0\x00'
        saved = checkpoint(root)
        assert saved > 0
        with server(root, 1) as (a, _), server(root, 2) as (b, _):
            concurrent_writers(a, b)
        assert checkpoint(root) > saved, 'last broker did not checkpoint on shutdown'
        # Reopen the checkpoint and the committed tail in a new process.
        with server(root, 1) as (a, current), connect(a, b'fresh', clean=True) as fresh:
            subscribe(fresh, b'retained')
            receive(fresh, b'retained', b'committed', retained=True)
            publish(fresh, b'data', b'before-db-stop')
            pg.send_signal(signal.SIGINT)
            assert current.wait(timeout=10) != 0, 'broker ran without its database'
            pg.wait(timeout=10)
            assert not fresh.recv(1)
    with postgres(root), server(root, 3) as (c, _), connect(c, b'device', resume=True) as sub:
        receive(sub, b'data', b'before-db-stop')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='mqxdb-', dir='/tmp') as directory:
        exercise(Path(directory))
    print('Shared PostgreSQL: write order, takeover, offline replay, QoS 2, will, checkpoint and restart passed')
