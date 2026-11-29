"""Run one Mosquitto 2.1.4 dynsec scenario with an explicitly selected broker."""

import runpy
import socket
import subprocess
import sys
import time
from pathlib import Path


def main():
    broker_kind, binary, plugin, path, port_arg, converter = sys.argv[1:]
    script = Path(path)
    sys.path[:0] = [str(script.parent), str(script.parent.parent)]
    import mosq_paths
    import mosq_test

    mosq_paths.plugin_dynamic_security = Path(plugin)
    upstream_start = mosq_test.start_broker
    children = []

    # Use the same port allocator as the Rust fixtures running alongside us.
    assigned_port = int(port_arg)

    def start_broker(filename, *, use_conf, port, **kwargs):
        assert use_conf and port == assigned_port
        conf = Path(filename).with_suffix(".conf")
        text = conf.read_text()
        listener = f"listener {port} 127.0.0.1\n"
        if listener not in text.splitlines(keepends=True):
            original = f"listener {port}\n"
            assert original in text.splitlines(keepends=True), f"{conf}: missing {original!r}"
            text = text.replace(original, listener, 1)
        if broker_kind == "Mosquitto":
            conf.write_text(text)
            command = [binary, "-c", str(conf), "-v"]
        else:
            # Upstream can change the source file before calling start_broker again.
            json_conf = conf.with_suffix(".mqextended.json")
            json_conf.write_text(
                subprocess.check_output([converter], input=text, encoding="utf-8"),
                encoding="utf-8",
            )
            command = [binary, "-c", str(json_conf)]
        broker = upstream_start(filename, cmd=command, port=port, check_port=False, **kwargs)
        children.append(broker)
        deadline = time.monotonic() + 10
        while broker.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    return broker
            except OSError:
                time.sleep(0.02)
        raise RuntimeError(
            f"Broker did not start (status {broker.poll()}):\n{mosq_test.broker_log(broker)}"
        )

    sys.argv = [str(script), port_arg]
    mosq_test.start_broker = start_broker
    try:
        runpy.run_path(str(script), run_name="__main__")
    finally:
        for broker in children:
            if broker.poll() is None:
                broker.kill()
                broker.wait()


if __name__ == "__main__":
    main()
