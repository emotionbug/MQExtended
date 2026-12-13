#!/usr/bin/env python3
"""Two brokers sharing an isolated DB. Non-PostgreSQL runs need a fresh test schema."""
import contextlib
import http.client
import json
import os
import select
import signal
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_postgres import postgres, binaries
BINARY = Path(os.environ.get('MQEXTENDED_BIN', 'target/debug/mqextended')).resolve()
ENGINE = os.environ.get('MQX_TEST_ENGINE', 'postgresql')
SCHEMA_MODE = os.environ.get('MQX_TEST_SCHEMA_MODE', 'auto')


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
    header = bytearray([kind])
    size = len(data)
    while size >= 128:
        header.append(128 | (size % 128))
        size //= 128
    header.append(size)
    sock.sendall(header + data)


def connect(addr, name, *, resume=False, clean=False, will=False):
    sock = socket.create_connection(('127.0.0.1', addr), timeout=12)
    body = field(b'MQTT') + bytes([4, 2 * clean + 12 * will, 0, 60]) + field(name)
    if will:
        body += field(b'loss') + field(b'offline')
    send(sock, 0x10, body)
    assert read(sock, 4) == bytes([32, 2, resume, 0])
    return sock


def subscribe(sock, topic, qos=1):
    send(sock, 0x82, b'\x00\x01' + field(topic) + bytes([qos]))
    assert read(sock, 5) == b'\x90\x03\x00\x01' + bytes([qos])


def unsubscribe(sock, topic):
    send(sock, 0xa2, b'\x00\x02' + field(topic))
    assert read(sock, 4) == b'\xb0\x02\x00\x02'


def ping(sock):
    send(sock, 0xc0)
    assert read(sock, 2) == b'\xd0\x00'
def publish(sock, topic, value, retain=False):
    send(sock, 0x32 + retain, field(topic) + b'\x00\x01' + value)
    assert read(sock, 4) == b'\x40\x02\x00\x01'


def delivery(sock, topic, *, retained=False, qos=1):
    kind, digit = read(sock, 2)
    assert kind == 0x30 + qos * 2 + retained, hex(kind)
    length = digit & 127
    for shift in (7, 14, 21):
        if digit < 128:
            break
        digit = read(sock, 1)[0]
        length |= (digit & 127) << shift
    assert digit < 128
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
def server(root, node, *, mode=SCHEMA_MODE, error=None, **options):
    mqtt, api = port(), port()
    while api == mqtt:
        api = port()
    config = root / f'node-{mqtt}.json'
    config.write_text(json.dumps({
        'allow_anonymous': True,
        **options,
        'listeners': [{'host': '127.0.0.1', 'port': mqtt},
                      {'host': '127.0.0.1', 'port': api, 'protocol': 'http_api'}],
        'shared_database': {'node_id': node, 'engine': ENGINE, 'schema_mode': mode,
                            'connection_file': str(root / 'database.conf')},
    }))
    cmd = [BINARY, '-c', config]
    subprocess.run([*cmd, '--test-config'], check=True, stdout=subprocess.DEVNULL)
    if mode == 'manual' and not error:
        subprocess.run([*cmd, '--check-schema'], check=True, stdout=subprocess.DEVNULL, timeout=10)
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(cmd, cwd=root, stdout=log, stderr=log)
        try:
            if error:
                assert proc.wait(timeout=8) != 0
                log.seek(0)
                assert error in log.read(), error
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
                        assert 'mqx_db_connected 1\n' in metrics
                        break
                    except (OSError, http.client.HTTPException):
                        time.sleep(.03)
            proc.api = api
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


def metric(proc, name):
    for line in request(proc.api, '/metrics').splitlines():
        if line.startswith(name + ' '):
            return int(line.split()[1])
    raise AssertionError(name)


def materialized(root):
    return int(subprocess.check_output([
        binaries() / 'psql', '-h', root, '-U', 'mqx', '-d', 'postgres', '-XAt',
        '-c', '''SELECT s.applied FROM mqextended.mqtt_state s CROSS JOIN mqextended.head h
                 WHERE s.applied=greatest(h.pos,(SELECT max(pos) FROM mqextended.journal_lanes))
                   AND s.applied_count=h.written+(SELECT sum(written) FROM mqextended.journal_lanes)''',
    ]))


@contextlib.contextmanager
def hold_sql(root, statement):
    with subprocess.Popen([
        binaries() / 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-h', root, '-U', 'mqx', '-d', 'postgres',
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as session:
        try:
            session.stdin.write(f'BEGIN; {statement};\n')
            session.stdin.flush()
            assert select.select([session.stdout], [], [], 5)[0] and session.stdout.readline().strip() == '1'
            yield
        finally:
            session.stdin.close()
            session.wait(timeout=5)


def schema_lifecycle(root):
    def sql(statement):
        return subprocess.check_output([
            binaries() / 'psql', '-XAtq', '-v', 'ON_ERROR_STOP=1', '-h', root, '-U', 'mqx', '-d', 'postgres',
        ], input=statement, text=True).strip()

    def eventually(predicate):
        deadline = time.monotonic() + 6
        while sql('SELECT ' + predicate) != 't':
            assert time.monotonic() < deadline, predicate
            time.sleep(.04)

    def hold(statement):
        return hold_sql(root, statement)

    def join_peer():
        with server(root, 3, mode='manual') as (mqtt, _), connect(mqtt, b'joiner', clean=True) as peer:
            ping(peer)

    def independent_progress(mqtt):
        with connect(mqtt, b'lock-test', clean=True) as pub, ThreadPoolExecutor(max_workers=1) as pool:
            with hold('SELECT 1 FROM mqextended.mqtt_state FOR UPDATE'):
                publish(pub, b'locked', b'before')
                eventually("""EXISTS (SELECT FROM pg_stat_activity WHERE application_name='mqextended'
                              AND wait_event_type='Lock' AND query LIKE '%mqtt_state%FOR UPDATE%')""")
                # Neither a blocked projection nor a joining broker waiting for
                # that projection may freeze the live broker's journal writes.
                joining = pool.submit(join_peer)
                eventually("""EXISTS (SELECT FROM pg_stat_activity WHERE application_name='mqextended'
                              AND wait_event_type='Lock' AND query LIKE '%runtime_data%FOR UPDATE%')""")
                publish(pub, b'locked', b'after')
                assert sql('SELECT applied < (SELECT max(pos) FROM mqextended.journal_lanes) FROM mqextended.mqtt_state') == 't'
            joining.result()
            with hold('SELECT 1 FROM mqextended.head FOR UPDATE'):
                # MQTT data writes no longer take the control row's lock.
                publish(pub, b'locked', b'parallel')
            with hold('SELECT 1 FROM mqextended.journal_lanes WHERE lane=1 FOR UPDATE'):
                expiry = sql('SELECT expires FROM mqextended.nodes WHERE id=1')
                send(pub, 0x32, field(b'locked') + b'\x00\x02pending')
                eventually(f"(SELECT expires > '{expiry}'::timestamptz FROM mqextended.nodes WHERE id=1)")
                # Renewal proceeds without the journal lock, but a PUBACK must not.
                assert not select.select([pub], [], [], 0)[0]
            assert read(pub, 4) == b'\x40\x02\x00\x02'

    def parallel_writers(a, b):
        # Pause the earlier lane *at commit*, after it has chosen its position.
        # The other writer must be durable but neither can expose the hole.
        sql("""CREATE FUNCTION pause_writer() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF position(convert_to('blocked-first','UTF8') IN NEW.data)>0 THEN
                    PERFORM pg_advisory_xact_lock(110413);
                    IF position(convert_to('abort','UTF8') IN NEW.data)>0 THEN
                        RAISE EXCEPTION 'reject the delayed transaction';
                    END IF;
                END IF;
                RETURN NEW;
            END$$;
            CREATE CONSTRAINT TRIGGER pause_writer AFTER INSERT ON mqextended.journal
                DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pause_writer();""")
        try:
            with connect(a, b'lane-a', clean=True) as low, connect(b, b'lane-b', clean=True) as high, \
                    connect(b, b'ordered-output', clean=True) as sink:
                subscribe(sink, b'parallel/#')
                for n, abort in enumerate([False, True], 1):
                    mid = n.to_bytes(2, 'big')
                    earlier = b'blocked-first-abort' if abort else b'blocked-first'
                    later = f'committed-second-{n}'.encode()
                    with hold('SELECT 1 FROM pg_advisory_xact_lock(110413)'):
                        send(low, 0x32, field(b'parallel/a') + mid + earlier)
                        eventually("""EXISTS (SELECT FROM pg_stat_activity WHERE application_name='mqextended'
                                           AND wait_event='advisory')""")
                        send(high, 0x32, field(b'parallel/b') + mid + later)
                        eventually(f"""EXISTS (SELECT FROM mqextended.journal
                            WHERE position(convert_to('{later.decode()}','UTF8') IN data)>0)""")
                        assert not select.select([low, high, sink], [], [], 0)[0]
                    if abort:
                        assert not low.recv(1), 'ACK on deferred rollback'
                    else:
                        assert read(low, 4) == b'\x40\x02' + mid
                        receive(sink, b'parallel/a', earlier)
                    assert read(high, 4) == b'\x40\x02' + mid
                    receive(sink, b'parallel/b', later)
                    ping(sink)
        finally:
            sql('DROP TRIGGER pause_writer ON mqextended.journal; DROP FUNCTION pause_writer()')

    def check(expected=None):
        # Even with auto configured, the preflight command must never apply DDL.
        config = root / 'check.json'
        config.write_text(json.dumps({'shared_database': {
            'node_id': 1, 'connection_file': str(root / 'database.conf'),
        }}))
        result = subprocess.run([BINARY, '-c', config, '--check-schema'], capture_output=True, timeout=10)
        if expected:
            assert result.returncode and expected in result.stderr, result
        else:
            current = sql('SELECT max(version) FROM mqextended.schema_migrations')
            assert result.returncode == 0 and f'version {current}'.encode() in result.stdout, result

    with postgres(root):
        check(b'required version ')
        with server(root, 1, mode='manual', error=b'required version '):
            pass
        assert sql("SELECT count(*) FROM pg_namespace WHERE nspname='mqextended'") == '0'
        ddl = subprocess.check_output([BINARY, '--print-schema', 'postgresql'], text=True)
        sql(ddl)
        version = int(sql('SELECT max(version) FROM mqextended.schema_migrations'))
        sql('''CREATE ROLE broker LOGIN;
               GRANT USAGE ON SCHEMA mqextended TO broker;
               GRANT SELECT, INSERT, UPDATE, DELETE ON mqextended.head, mqextended.journal, mqextended.nodes,
                   mqextended.journal_lanes,
                   mqextended.sessions, mqextended.messages, mqextended.subscriptions, mqextended.deliveries,
                   mqextended.mqtt_state, mqextended.retained_messages TO broker;''')
        connection = root / 'database.conf'
        owner = connection.read_text()
        connection.write_text(owner.replace('user=mqx ', 'user=broker '))
        check(b'check SELECT privileges')
        sql('GRANT SELECT ON mqextended.schema_migrations TO broker')
        check()
        sql(f'DELETE FROM mqextended.schema_migrations WHERE version={version}')
        with server(root, 1, mode='manual', error=b'required version '):
            pass
        sql(ddl)
        sql(f'INSERT INTO mqextended.schema_migrations (version) VALUES ({version + 1})')
        for mode in ['auto', 'manual']:
            with server(root, 1, mode=mode, error=b'newer than supported'):
                pass
        sql(f'DELETE FROM mqextended.schema_migrations WHERE version={version + 1}')
        for table, column in [('deliveries', 'packet_id'), ('head', 'written'), ('mqtt_state', 'applied_count'),
                              ('subscriptions', 'rotation_order')]:
            sql(f'ALTER TABLE mqextended.{table} RENAME COLUMN {column} TO unexpected')
            with server(root, 1, mode='manual', error=b'missing or inaccessible'):
                pass
            sql(f'ALTER TABLE mqextended.{table} RENAME COLUMN unexpected TO {column}')
        assert sql('SELECT (SELECT count(*) FROM mqextended.head) + (SELECT count(*) FROM mqextended.nodes)') == '0'
        # Periodic $SYS replacements would independently check deliveries
        # for orphan references during the filter-only lock test below.
        with server(root, 1, mode='manual', sys_interval=0) as (mqtt, _):
            independent_progress(mqtt)
            for name in (b'first', b'second'):
                with connect(mqtt, name) as sub:
                    subscribe(sub, b'devices/#')
                    send(sub, 0xe0)
                    assert not sub.recv(1)
            with connect(mqtt, b'writer') as pub:
                publish(pub, b'schema', b'persisted', retain=True)
                # Equal publications stay distinct; subscribers share each publication.
                publish(pub, b'devices/1', b'\x00\xff', retain=True)
                publish(pub, b'devices/1', b'\x00\xff', retain=True)
                send(pub, 0x34, field(b'devices/2') + b'\x00\x07pending')
                assert read(pub, 4) == b'\x50\x02\x00\x07'
                # The broker stays online while the coordinator materializes the rows.
                deadline = time.monotonic() + 8
                while sql("SELECT count(*) FROM mqextended.retained_messages WHERE topic='devices/1'") != '1':
                    assert time.monotonic() < deadline, 'retained row not visible while serving'
                    time.sleep(.05)
                assert sql("SELECT count(*) FROM mqextended.subscriptions WHERE topic_filter='devices/#'") == '2'
                assert sql("SELECT count(*) FROM mqextended.sessions WHERE owner_node=0 AND persistent=1") == '2'
                # The incoming QoS 2 exchange stays open. A filter-only checkpoint
                # must not read or rewrite that delivery while the table is locked.
                eventually("EXISTS (SELECT FROM mqextended.deliveries WHERE phase='await_pubrel')")
                with hold('LOCK mqextended.deliveries IN ACCESS EXCLUSIVE MODE; SELECT 1'):
                    subscribe(pub, b'independent/#')
                    saved_filter = "EXISTS (SELECT FROM mqextended.subscriptions WHERE topic_filter='independent/#')"
                    eventually(saved_filter)
                    unsubscribe(pub, b'independent/#')
                    eventually('NOT ' + saved_filter)
                # Only the DUP bit changes. The delivery already proves the
                # publication exists; no second read of messages is needed.
                with hold('LOCK mqextended.messages IN ACCESS EXCLUSIVE MODE; SELECT 1'):
                    send(pub, 0x3c, field(b'devices/2') + b'\x00\x07pending')
                    assert read(pub, 4) == b'\x50\x02\x00\x07'
                    eventually("""EXISTS (SELECT FROM mqextended.deliveries
                                          WHERE phase='await_pubrel' AND duplicate_flag=1)""")
        # Reapplying the initial DDL must not reset the cursor or discard pending deliveries.
        sql(ddl)
        check()
        assert sql("""SELECT s.applied = greatest(h.pos, max(l.pos)) AND s.applied > 0
                             AND s.applied_count = h.written + sum(l.written) AND sum(l.written) > 0
                      FROM mqextended.mqtt_state s CROSS JOIN mqextended.head h CROSS JOIN mqextended.journal_lanes l
                      GROUP BY s.applied, s.applied_count, h.pos, h.written""") == 't'
        assert sql("""SELECT count(*), count(DISTINCT d.message_key), count(r.topic_key), min(encode(m.payload,'hex'))
                      FROM mqextended.deliveries d JOIN mqextended.messages m USING(message_key)
                      LEFT JOIN mqextended.retained_messages r USING(message_key) WHERE m.topic='devices/1'""") == '4|2|2|00ff'
        assert sql("SELECT packet_id FROM mqextended.deliveries WHERE phase='await_pubrel'") == '7'
        assert sql('SELECT count(*) FROM mqextended.journal') == '0'
        pinned = """SELECT d.seq_no, d.xmin, f.xmin FROM mqextended.deliveries d
                    JOIN mqextended.subscriptions f USING (client_key)
                    JOIN mqextended.messages m USING (message_key) WHERE m.topic='devices/1'
                    ORDER BY d.client_key, d.seq_no"""
        stable = sql(pinned)
        with server(root, 1, mode='manual') as (mqtt, broker):
            # No subscriber or publisher has resumed. The routing index
            # accounts for all pending records but has fetched no payloads.
            assert metric(broker, 'mqx_db_parked_deliveries') == 5
            assert metric(broker, 'mqx_db_demand_rows_total') == 0
            with connect(mqtt, b'writer', resume=True) as pub:
                assert metric(broker, 'mqx_db_demand_rows_total') == 1
                send(pub, 0x62, b'\x00\x07')
                assert read(pub, 4) == b'\x70\x02\x00\x07'
            eventually("""(SELECT count(*) FROM mqextended.deliveries d JOIN mqextended.messages m USING (message_key)
                          WHERE m.topic='devices/2') = 2""")
            # Appending to each offline queue must leave its existing deliveries
            # and subscription untouched, even across a coordinator restart.
            assert sql(pinned) == stable
            assert metric(broker, 'mqx_db_demand_rows_total') == 1
            with connect(mqtt, b'lookup', clean=True) as lookup:
                subscribe(lookup, b'unrelated/#')
                assert metric(broker, 'mqx_db_demand_rows_total') == 1
                subscribe(lookup, b'devices/#')
                receive(lookup, b'devices/1', b'\x00\xff', retained=True)
                assert metric(broker, 'mqx_db_demand_rows_total') == 2
            queue = "FROM mqextended.deliveries d JOIN mqextended.sessions s USING (client_key) WHERE s.client_id='first'"
            tail = f'SELECT d.seq_no, d.xmin {queue} ORDER BY d.seq_no DESC LIMIT 1'
            for name in (b'first', b'second'):
                with connect(mqtt, name, resume=True) as sub:
                    if name == b'first':
                        eventually(f"(SELECT count(*) {queue} AND phase='await_puback') = 3")
                        last_packet = sql(tail)
                    receive(sub, b'devices/1', b'\x00\xff')
                    if name == b'first':
                        eventually(f"(SELECT count(*) {queue}) = 2")
                        assert sql(tail) == last_packet
                    receive(sub, b'devices/1', b'\x00\xff')
                    receive(sub, b'devices/2', b'pending')
                    ping(sub)
                with connect(mqtt, name, clean=True) as fresh:
                    ping(fresh)
            with connect(mqtt, b'cleanup', clean=True) as pub:
                publish(pub, b'devices/1', b'', retain=True)
        assert sql("SELECT count(*) FROM mqextended.messages WHERE topic LIKE 'devices/%'") == '0'
        assert sql("SELECT count(*) FROM mqextended.subscriptions WHERE topic_filter='devices/#'") == '0'
        assert sql("SELECT count(*) FROM mqextended.sessions WHERE client_id IN ('first','second')") == '0'
        # A current schema does not require CREATE privileges even in auto mode.
        with server(root, 1, mode='auto') as (mqtt, _), connect(mqtt, b'read', clean=True) as sub:
            subscribe(sub, b'schema')
            receive(sub, b'schema', b'persisted', retained=True)
        with server(root, 1, mode='manual') as (a, first), server(root, 2, mode='manual') as (b, _):
            parallel_writers(a, b)
            assert first.wait(timeout=6) != 0
        # More than one inline page's byte budget, interleaved with small
        # entries. Restart from an unprojected tail rather than a warm cache.
        large = b'\x00\xff' * (512 * 1024)
        values = [large, b'one', large + b'2', b'three', large + b'4', large + b'5']
        with server(root, 5, mode='manual') as (mqtt, writer), \
                connect(mqtt, b'backlog') as sub, connect(mqtt, b'bulk', clean=True) as pub:
            subscribe(sub, b'bulk')
            send(sub, 0xe0)
            assert not sub.recv(1)
            with hold('SELECT 1 FROM mqextended.mqtt_state FOR UPDATE'):
                for payload in values:
                    publish(pub, b'bulk', payload)
                writer.kill()
                writer.wait(timeout=5)
        with server(root, 6, mode='manual') as (mqtt, _), connect(mqtt, b'backlog', resume=True) as sub:
            for payload in values:
                receive(sub, b'bulk', payload)
            ping(sub)
        # Lose a committed but unprojected command. A rejected restart must
        # not reserve a new node ID, add a lane or retire any other broker.
        with server(root, 4, mode='manual') as (mqtt, writer), connect(mqtt, b'gap', clean=True) as pub:
            with hold('SELECT 1 FROM mqextended.mqtt_state FOR UPDATE'):
                publish(pub, b'gap', b'unprojected-command')
                writer.kill()
                writer.wait(timeout=5)
        assert sql("""DELETE FROM mqextended.journal
                      WHERE position(convert_to('unprojected-command','UTF8') IN data)>0 RETURNING 1""") == '1'
        members = sql('SELECT id,token FROM mqextended.nodes ORDER BY id')
        with server(root, 7, mode='manual', error=b'gap in shared database journal'):
            pass
        assert sql('SELECT id,token FROM mqextended.nodes ORDER BY id') == members
        assert sql('SELECT count(*) FROM mqextended.journal_lanes WHERE lane=7') == '0'
        print('postgresql: DBA install, parallel commits, rollback, concurrent startup, gap rejection, incremental MQTT rows, QoS 2 restart and cleanup passed')

def journal_pressure(root):
    def wait_pressure(value):
        until = time.monotonic() + 8
        while metric(broker, 'mqx_db_journal_pressure') != value:
            assert time.monotonic() < until, 'journal pressure did not change'
            time.sleep(.05)

    with postgres(root), server(root, 1, max_journal_bytes=32768, sys_interval=0) as (mqtt, broker):
        with connect(mqtt, b'live', clean=True) as pub:
            with hold_sql(root, 'SELECT 1 FROM mqextended.mqtt_state FOR UPDATE'):
                for mid in (1, 2, 3):
                    body = field(b'large') + mid.to_bytes(2, 'big') + b'x' * 12000
                    send(pub, 0x32, body)
                    assert read(pub, 4) == bytes([0x40, 2, 0, mid])
                wait_pressure(1)
                assert metric(broker, 'mqx_db_journal_bytes') >= 32768
                ping(pub)
                client = http.client.HTTPConnection('127.0.0.1', broker.api, timeout=2)
                try:
                    client.request('GET', '/api/v1/mqx/ready')
                    assert client.getresponse().status == 503
                finally:
                    client.close()
            wait_pressure(0)
            assert metric(broker, 'mqx_db_journal_pruned_total') > 0
            request(broker.api, '/api/v1/mqx/ready')
            publish(pub, b'after', b'can write')


def wildcard_budget(root):
    limits = dict(max_inflight_messages=1, max_queued_messages=2,
                  global_max_queued_bytes=20, sys_interval=0)
    values = (b'12345', b'0123456789', b'abc', b'too big', b'd', b'e')
    with postgres(root):
        with server(root, 1, **limits) as (a, _), connect(a, b'source', clean=True) as pub:
            for index, payload in enumerate(values):
                publish(pub, f'budget/{index}'.encode(), payload, retain=True)
        with server(root, 1, **limits) as (a, owner), server(root, 2, **limits) as (b, peer):
            with connect(a, b'clean', clean=True) as transient:
                subscribe(transient, b'budget/4')
                receive(transient, b'budget/4', values[4], retained=True)
                ping(transient)
                with connect(b, b'barrier', clean=True) as barrier:
                    ping(barrier)
                assert metric(owner, 'mqx_db_demand_rows_total') == 1
                assert metric(peer, 'mqx_db_demand_rows_total') == 0
            with connect(a, b'limited') as sub:
                subscribe(sub, b'budget/#')
                # One in flight plus three queued. A large value fails the
                # remaining global budget, but a later small value fits.
                assert metric(owner, 'mqx_db_demand_rows_total') == 5
                for index in (0, 1, 2, 4):
                    receive(sub, f'budget/{index}'.encode(), values[index], retained=True)
                ping(sub)
                with connect(b, b'barrier', clean=True) as barrier:
                    ping(barrier)
                assert metric(peer, 'mqx_db_demand_rows_total') == 4


def churn(root):
    with postgres(root):
        cfg = dict(global_max_retained_messages=16, global_max_retained_bytes=512,
                   max_subscriptions_per_client=2, global_max_queued_messages=16,
                   global_max_queued_bytes=512, sys_interval=0)
        for cycle in range(3):
            names = [f'c{cycle}/{i}'.encode() for i in range(16)]
            with server(root, 1, **cfg) as (mqtt, broker):
                assert metric(broker, 'mqx_db_demand_rows_total') == 0
                with connect(mqtt, b'sleeper') as sub:
                    subscribe(sub, b'+/+')
                    send(sub, 0xe0)
                    assert not sub.recv(1)
                with connect(mqtt, b'writer', clean=True) as pub:
                    for topic in names:
                        publish(pub, topic, topic.ljust(32, b'_'), retain=True)
                    publish(pub, b'over/budget', b'x', retain=True)
                    assert metric(broker, 'mqx_retained_bytes') == 512
                    assert metric(broker, 'mqx_queued_bytes') == 512
            with server(root, 2, **cfg) as (mqtt, broker):
                assert metric(broker, 'mqx_db_parked_deliveries') == 16
                assert metric(broker, 'mqx_queued_bytes') == 512
                with connect(mqtt, b'sleeper', resume=True) as sub:
                    assert metric(broker, 'mqx_db_parked_deliveries') == 0
                    for topic in names:
                        receive(sub, topic, topic.ljust(32, b'_'))
                    ping(sub)
                with connect(mqtt, b'sleeper', clean=True) as sub:
                    ping(sub)
                with connect(mqtt, b'writer', clean=True) as pub:
                    for topic in names:
                        publish(pub, topic, b'', retain=True)
                    assert metric(broker, 'mqx_retained_bytes') == 0
                    assert metric(broker, 'mqx_queued_bytes') == 0
            assert subprocess.check_output([
                binaries() / 'psql', '-h', root, '-U', 'mqx', '-d', 'postgres', '-XAt',
                '-c', 'SELECT (SELECT count(*) FROM mqextended.messages) + '
                      '(SELECT count(*) FROM mqextended.deliveries) + (SELECT count(*) FROM mqextended.journal)',
            ]).strip() == b'0'


def exercise(root):
    if ENGINE != 'postgresql':
        (root / 'database.conf').write_bytes(Path(os.environ['MQX_TEST_CONNECTION_FILE']).read_bytes())
    with postgres(root) if ENGINE == 'postgresql' else contextlib.nullcontext() as pg:
        with server(root, 1) as (a, first), server(root, 2) as (b, _):
            with server(root, 1, error=b'node_id already in use'):
                pass
            concurrent_writers(a, b)
            with connect(a, b'device') as sub, connect(b, b'writer') as pub:
                subscribe(sub, b'data')
                publish(pub, b'data', b'live')
                receive(sub, b'data', b'live')
                # CONNECT on another socket may overtake a PUBACK still in transit.
                # Observe the next response on this stream before taking ownership.
                ping(sub)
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
                        ping(resumed)
            with connect(b, b'watch', clean=True) as watch, connect(a, b'sensor', will=True) as sensor:
                subscribe(watch, b'loss')
                send(sensor, 0x30, field(b'loss') + b'remote')
                receive(watch, b'loss', b'remote', qos=0)
                first.kill()
                first.wait(timeout=5)
                receive(watch, b'loss', b'offline')
                ping(watch)
        if pg:
            saved = materialized(root)
            assert saved > 0
        # Deliberately reuse a lane. Distinct brokers still own separate
        # leases and must serialize on that lane without dropping a command.
        with server(root, 1) as (a, _), server(root, 65) as (b, _):
            concurrent_writers(a, b)
            # Cross a recovery page within one client. Digest order differs
            # from both insertion order and lexical topic order.
            topics = [f'page/{(i * 17) % 131}'.encode() for i in range(131)]
            # Exercise CLOB and BLOB binds beyond Oracle 19c's standard
            # VARCHAR2/RAW limits, including a binary retained value.
            topics.append(b'page/' + b'x' * 4096)
            # Join a third member after rotating the first one. Neither
            # client-key order nor original join order gives the right queue.
            group = b'$share/work/jobs'
            with connect(a, b'worker-a') as x, connect(b, b'worker-b') as y, connect(a, b'jobs', clean=True) as pub:
                subscribe(x, group)
                subscribe(y, group)
                publish(pub, b'jobs', b'first')
                receive(x, b'jobs', b'first')
                ping(x)
                with connect(a, b'worker-c') as z:
                    subscribe(z, group)
                    subscribe(y, group, 0)
            with connect(a, b'edits') as edits:
                subscribe(edits, b'edit/stable')
                subscribe(edits, b'edit/replace')
                subscribe(edits, b'edit/drop')
                subscribe(edits, b'edit/rejoin')
                send(edits, 0xe0)
                assert not edits.recv(1)
            with connect(a, b'discard') as old:
                subscribe(old, b'page/#')
                subscribe(old, b'trash')
                send(old, 0xe0)
                assert not old.recv(1)
            with connect(a, b'pages') as sub, connect(b, b'source', clean=True) as pub:
                publish(pub, b'trash', b'unreferenced after reset')
                for topic in topics:
                    subscribe(sub, b'filter/' + topic)
                    publish(pub, topic, bytes([0, 255]) + topic, retain=True)
                send(sub, 0xe0)
                assert not sub.recv(1)
                publish(pub, b'filter/' + topics[0], b'parked')
                # Cross the delivery page boundary and the body byte budget.
                large = b'\x00\xff' * (512 * 1024 + 1)
                for topic in topics[1:]:
                    publish(pub, b'filter/' + topic, large if topic == topics[64] else topic)
        if pg:
            assert materialized(root) > saved, 'last broker did not persist MQTT rows on shutdown'
        # Reopen from MQTT rows, then recover any committed journal tail.
        with server(root, 1) as (a, current), connect(a, b'fresh', clean=True) as fresh:
            reads = metric(current, 'mqx_db_demand_rows_total')
            # Drop more than a page of parked deliveries without resuming
            # them. All but one publication are still retained.
            with connect(a, b'discard', clean=True) as old:
                send(old, 0xe0)
                assert not old.recv(1)
            parked = metric(current, 'mqx_db_parked_deliveries')
            publish(fresh, b'filter/' + topics[-1], b'last filter')
            deadline = time.monotonic() + 8
            while metric(current, 'mqx_db_parked_deliveries') <= parked:
                assert time.monotonic() < deadline, 'offline append was not materialized'
                time.sleep(.05)
            assert metric(current, 'mqx_db_demand_rows_total') == reads
            with connect(a, b'worker-b', resume=True) as y, connect(a, b'worker-c', resume=True) as z:
                publish(fresh, b'jobs', b'second')
                receive(y, b'jobs', b'second', qos=0)
                # A selected offline member must rotate too.
                publish(fresh, b'jobs', b'third')
                publish(fresh, b'jobs', b'fourth')
                receive(z, b'jobs', b'fourth')
                ping(z)
                unsubscribe(y, group)
                subscribe(y, group)
            with connect(a, b'edits', resume=True) as edits:
                subscribe(edits, b'edit/replace', 0)
                unsubscribe(edits, b'edit/drop')
                unsubscribe(edits, b'edit/rejoin')
                subscribe(edits, b'edit/rejoin')
                send(edits, 0xe0)
                assert not edits.recv(1)
            with connect(a, b'pages', resume=True) as sub:
                receive(sub, b'filter/' + topics[0], b'parked')
                for topic in topics[1:]:
                    receive(sub, b'filter/' + topic, large if topic == topics[64] else topic)
                receive(sub, b'filter/' + topics[-1], b'last filter')
                subscribe(sub, b'page/#')
                for topic in topics:
                    receive(sub, topic, bytes([0, 255]) + topic, retained=True)
                ping(sub)
            subscribe(fresh, b'retained')
            receive(fresh, b'retained', b'committed', retained=True)
        with server(root, 1) as (a, current), connect(a, b'fresh', clean=True) as fresh:
            with connect(a, b'worker-a', resume=True) as x, connect(a, b'worker-c', resume=True) as z:
                receive(x, b'jobs', b'third')
                publish(fresh, b'jobs', b'fifth')
                receive(x, b'jobs', b'fifth')
                publish(fresh, b'jobs', b'sixth')
                receive(z, b'jobs', b'sixth')
                ping(x)
                ping(z)
            with connect(a, b'edits', resume=True) as edits:
                for name in (b'drop', b'rejoin', b'replace', b'stable'):
                    publish(fresh, b'edit/' + name, name)
                for name, qos in [(b'rejoin', 1), (b'replace', 0), (b'stable', 1)]:
                    receive(edits, b'edit/' + name, name, qos=qos)
                ping(edits)
            # Reuse a client key before the next checkpoint. Its previous
            # filters must not attach to the replacement session.
            with connect(a, b'edits', clean=True) as edits:
                subscribe(edits, b'edit/temporary')
                send(edits, 0xe0)
                assert not edits.recv(1)
            with connect(a, b'edits') as edits:
                subscribe(edits, b'edit/new')
        with server(root, 1) as (a, current), connect(a, b'fresh', clean=True) as fresh:
            with connect(a, b'edits', resume=True) as edits:
                for name in (b'stable', b'temporary', b'new'):
                    publish(fresh, b'edit/' + name, name)
                receive(edits, b'edit/new', b'new')
                ping(edits)
            publish(fresh, b'data', b'before-db-stop')
            if pg:
                pg.send_signal(signal.SIGINT)
                assert current.wait(timeout=10) != 0, 'broker ran without its database'
                pg.wait(timeout=10)
                assert not fresh.recv(1)
    with postgres(root) if ENGINE == 'postgresql' else contextlib.nullcontext(), \
            server(root, 3) as (c, _), connect(c, b'device', resume=True) as sub:
        receive(sub, b'data', b'before-db-stop')
        with connect(c, b'discard', clean=False) as fresh:
            subscribe(fresh, topics[0])
            receive(fresh, topics[0], bytes([0, 255]) + topics[0], retained=True)
        if ENGINE == 'postgresql':
            end = time.monotonic() + 8
            while subprocess.check_output([
                binaries() / 'psql', '-h', root, '-U', 'mqx', '-d', 'postgres', '-XAt',
                '-c', "SELECT count(*) FROM mqextended.messages WHERE topic='trash'",
            ]).strip() != b'0':
                assert time.monotonic() < end, 'deleted inbox still owns a publication'
                time.sleep(.05)


if __name__ == '__main__':
    if ENGINE == 'postgresql':
        with tempfile.TemporaryDirectory(prefix='mqxschema-', dir='/tmp') as directory:
            schema_lifecycle(Path(directory))
        with tempfile.TemporaryDirectory(prefix='mqxwild-', dir='/tmp') as directory:
            wildcard_budget(Path(directory))
        with tempfile.TemporaryDirectory(prefix='mqxchurn-', dir='/tmp') as directory:
            churn(Path(directory))
        with tempfile.TemporaryDirectory(prefix='mqxpressure-', dir='/tmp') as directory:
            journal_pressure(Path(directory))
        print('postgresql: demand reads, three fill/drain cycles and journal pressure recovery passed')
    with tempfile.TemporaryDirectory(prefix='mqxdb-', dir='/tmp') as directory:
        exercise(Path(directory))
    print(f'{ENGINE}: write order, takeover, offline replay, QoS 2, will, MQTT rows and restart passed')
