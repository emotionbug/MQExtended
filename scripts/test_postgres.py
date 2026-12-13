"""PostgreSQL fixture shared by the broker integration tests."""
import contextlib
import os
import subprocess
import time
from pathlib import Path


def binaries():
    if path := os.environ.get('MOSQUITTO_AUTH_PLUG_POSTGRES'):
        return Path(path)
    return Path(subprocess.check_output(['pg_config', '--bindir'], text=True).strip())


@contextlib.contextmanager
def postgres(root):
    PG = binaries()
    (root / 'database.conf').write_text(f'host={root} user=mqx dbname=postgres sslmode=disable\n')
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
