# SPDX-License-Identifier: AGPL-3.0-only
"""Run inside a disposable mount and network namespace with loopback up."""

import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


def check_delegation():
    # Keep the child unprivileged. Only supplementary group membership changes.
    probe = """
import json, socket, sys
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(3)
    try:
        client.connect("/run/daer/" + sys.argv[1])
    except PermissionError:
        sys.exit(77)
    client.sendall(b'{"v":1,"method":"elections.list"}\\n')
    reply = json.loads(client.makefile("rb").readline())
    if not reply.get("ok"):
        sys.exit(1)
"""
    for name, groups, expected in (
        ("admin.sock", [0], 0),
        ("admin.sock", [], 77),
        ("status.sock", [0], 77),
    ):
        result = subprocess.run(
            [sys.executable, "-c", probe, name],
            user=65534, group=65534, extra_groups=groups, timeout=6, cwd="/",
        )
        if result.returncode != expected:
            raise RuntimeError(f"unexpected access to {name} for groups {groups}")
    print("admin delegation and status isolation passed", flush=True)


def capacity(binary, directory, pid):
    def snapshot():
        report = json.loads(
            subprocess.check_output([binary, "status", "--json"], timeout=8)
        )
        if report["snapshot_source"] != "socket" or report["snapshot_age_ms"] is None:
            raise RuntimeError("the socket must report a timestamped live sample")
        if report["pid"] != pid:
            raise RuntimeError("wrong status process")
        return report

    def wait_for(expected):
        for _ in range(40):
            report = snapshot()
            if report["capacity"]["dns"]["tcp"]["current"] == expected:
                return report
            time.sleep(0.2)
        raise RuntimeError(report["capacity"])

    address = ("127.0.0.1", 53)
    limit = snapshot()["capacity"]["dns"]["tcp"]["limit"]
    if not 1 <= limit <= 512:
        raise RuntimeError("unexpected DNS capacity")
    # Local x.reject A question, answered by policy without an upstream.
    question = bytes.fromhex(
        "1234 0100 0001 0000 0000 0000 0178 0672656a656374 00 0001 0001"
    )

    def verify_reply(reply):
        if (
            len(reply) < 12
            or reply[:2] != question[:2]
            or not reply[2] & 128
            or reply[3] & 15 != 5
        ):
            raise RuntimeError("expected REFUSED from local policy")

    with ExitStack() as clients:
        for _ in range(limit):
            clients.enter_context(socket.create_connection(address, timeout=2))
        report = wait_for(limit)
        if report["event_counters"].get("dns.workers_full") != 1:
            raise RuntimeError("saturation must count one pause")
        # Falsifiers: a queued TCP query completes before a slot frees,
        # or the TCP backlog prevents the independent UDP service answering.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.sendto(question, address)
            verify_reply(udp.recv(512))
        with socket.create_connection(address, timeout=2) as queued:
            queued.sendall(len(question).to_bytes(2, "big") + question)
            if select.select([queued], [], [], 0.1)[0]:
                raise RuntimeError("saturated listener admitted an extra query")
            clients.close()
            length = int.from_bytes(queued.recv(2, socket.MSG_WAITALL), "big")
            verify_reply(queued.recv(length, socket.MSG_WAITALL))
    wait_for(0)
    check_delegation()
    bundle = directory / "bundle"
    subprocess.run([binary, "status", "--bundle", bundle], check=True, timeout=8)
    data = json.loads((bundle / "snapshot.json").read_text())
    dns = data["capacity"]["dns"]
    if (
        dns["tcp"]["peak"] != limit
        or dns["udp"]["peak"] != 1
        or dns["tcp"]["current"] != 0
    ):
        raise RuntimeError(dns)
    if not json.loads((bundle / "manifest.json").read_text())["source"].startswith(
        "live"
    ):
        raise RuntimeError("bundle read a fallback instead of the live socket")
    events = [
        json.loads(line)["fields"]
        for line in (bundle / "events.jsonl").read_text().splitlines()
    ]
    if not any(
        e.get("event") == "dns.workers_full"
        and e.get("transport") == "tcp"
        and e.get("limit") == limit
        for e in events
    ):
        raise RuntimeError("missing typed saturation evidence")
    print(
        "DNS saturation, UDP isolation, TCP recovery and live bundle passed",
        dns,
        flush=True,
    )


def verify(binary, busy):
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for kind in busy:
            bound = stack.enter_context(socket.socket(socket.AF_INET, kind))
            bound.bind(("127.0.0.1", 53))
            if kind == socket.SOCK_STREAM:
                bound.listen()
        notify = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        notify.bind(str(directory / "notify"))
        notify.settimeout(0.1)
        config = directory / "test.toml"
        config.write_text("""wan-interface = ["lo"]
disable-waiting-network = true
[dns]
bind = "127.0.0.1"
upstream = ["local:udp://127.0.0.1:5353"]
[dns.request]
rules = ["qname(reject) -> reject"]
default = "local"
[routing]
default = "direct"
""")
        # Falsifier: disk publication fails throughout this test. A live
        # inspector that reopens the crash file cannot satisfy the checks.
        fallback = directory / "state.json"
        fallback.mkdir()
        child = subprocess.Popen(
            [binary, "run", "--no-datapath", "-c", config],
            env=dict(
                os.environ,
                NOTIFY_SOCKET=str(directory / "notify"),
                DAER_STATUS_STATE=str(fallback),
                DAER_ADMIN_GROUP="root",
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        ready = False
        try:
            for _ in range(100):
                try:
                    ready |= b"READY=1" in notify.recv(4096).splitlines()
                except TimeoutError:
                    if child.poll() is not None:
                        break
                if ready:
                    break
            if busy:
                output = child.communicate(timeout=3)[0]
                if (
                    ready
                    or child.returncode == 0
                    or b"bind DNS listeners" not in output
                ):
                    raise RuntimeError(output)
            else:
                if not ready or child.poll() is not None:
                    raise RuntimeError("no readiness with both DNS ports free")
                capacity(binary, directory, child.pid)
                child.terminate()
                if child.wait(timeout=8) != 0:
                    raise RuntimeError("SIGTERM failed")
        finally:
            child.kill()
            child.wait(timeout=5)


for busy in (
    [],
    [socket.SOCK_STREAM],
    [socket.SOCK_DGRAM],
    [socket.SOCK_STREAM, socket.SOCK_DGRAM],
):
    verify(sys.argv[1], busy)
print("DNS readiness passed")
