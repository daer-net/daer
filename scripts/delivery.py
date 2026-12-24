# SPDX-License-Identifier: AGPL-3.0-only
"""Correlate one HTTP exchange with structured daemon events on a clean test host."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EVENTS = Path("/run/daer/events.jsonl")


def command(*args):
    return subprocess.check_output(args, timeout=35, text=True)


def topology():
    links = json.loads(command("bpftool", "-j", "link", "show"))
    qdiscs = json.loads(command("tc", "-j", "qdisc", "show"))
    if not isinstance(links, list) or not isinstance(qdiscs, list):
        raise TypeError("incomplete network snapshot")
    return (
        sorted(
            (link["id"], link["prog_id"]) for link in links if link["type"] == "tcx"
        ),
        sorted(
            json.dumps(
                {
                    key: q.get(key)
                    for key in ("dev", "kind", "handle", "parent", "root", "options")
                },
                sort_keys=True,
            )
            for q in qdiscs
        ),
    )


def clean():
    return not any(
        Path(p).exists()
        for p in (
            "/sys/class/net/daer0",
            "/run/netns/daer0ns",
            "/proc/sys/net/ipv4/conf/daer0",
            "/proc/sys/net/ipv6/conf/daer0",
        )
    )


def request(url):
    data = command(
        "curl",
        "-q",
        "--noproxy",
        "*",
        "-4",
        "-sS",
        "--max-time",
        "30",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{local_ip}:%{local_port} %{remote_ip}:%{remote_port}",
        url,
    )
    status, src, dst = data.split()
    if status != "200":
        raise RuntimeError(f"unexpected HTTP status {status}")
    return src, dst


def proof(events, endpoints, node):
    src, dst = endpoints
    decisions = [
        e
        for e in events
        if e.get("event") == "flow.decided"
        and e.get("source") == src
        and e.get("destination") == dst
    ]
    if len(decisions) != 1 or decisions[0].get("outbound") != "proxy":
        return False
    flow = decisions[0].get("flow_id")
    related = [e for e in events if e.get("flow_id") == flow]
    selected = [e for e in related if e.get("event") == "flow.node_selected"]
    closed = [e for e in related if e.get("event") == "flow.closed"]
    return bool(
        flow
        and len(selected) == len(closed) == 1
        and selected[0].get("node")
        and (not node or selected[0]["node"] == node)
        and closed[0].get("destination") == dst
        and closed[0].get("outcome") == "clean"
        and min(closed[0].get("to_upstream", 0), closed[0].get("to_client", 0)) > 0
    )


def run(binary, config, url, node=None, direct=None, exercise=None):
    if not clean():
        raise RuntimeError("requires a clean disposable host")
    request(url)
    before = topology()
    with (
        tempfile.TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify,
    ):
        notify.bind(tmp + "/ready")
        notify.settimeout(0.2)
        env = dict(
            os.environ,
            NOTIFY_SOCKET=tmp + "/ready",
            RUST_LOG="info,daer_control::decide=trace,daer_relay=debug",
        )
        with (
            tempfile.TemporaryFile() as log,
            subprocess.Popen(
                [binary, "run", "-c", config, "--object", "target/ebpf/datapath.bpf.o"],
                env=env,
                stdout=log,
                stderr=log,
            ) as daemon,
        ):
            try:
                for _ in range(150):
                    if daemon.poll() is not None:
                        raise RuntimeError(f"startup failed ({daemon.returncode})")
                    try:
                        if b"READY=1" in notify.recv(4096).splitlines():
                            break
                    except TimeoutError:
                        continue
                else:
                    raise TimeoutError("no READY")
                if not set(topology()[0]).difference(before[0]) or clean():
                    raise RuntimeError("no new TCX attachment or ingress")
                with EVENTS.open("rb") as stream:
                    stream.seek(0, 2)
                    measured = request(url)
                    control = request(direct) if direct else None
                    for _ in range(60):
                        time.sleep(0.1)
                        start = stream.tell()
                        lines = stream.readlines()
                        stream.seek(start)
                        events = [
                            json.loads(line)["fields"]
                            for line in lines
                            if line.endswith(b"\n")
                        ]
                        if proof(events, measured, node):
                            break
                    else:
                        raise RuntimeError(
                            "missing proxy decision, node or clean close for measured request"
                        )
                    if control and proof(events, control, node):
                        raise RuntimeError("direct HTTP 200 accepted as proxy delivery")
                print(
                    "TCX delivery: the redirected flow reached the daemon and returned 200",
                    flush=True,
                )
                if exercise:
                    exercise()
            except BaseException:
                if direct:  # only print diagnostics in the synthetic lab
                    log.seek(0)
                    print(log.read().decode(errors="replace")[-4500:], file=sys.stderr)
                raise
            finally:
                daemon.kill()
                if daemon.wait(timeout=10) != -9:
                    raise RuntimeError("daemon did not terminate by SIGKILL")
        for _ in range(30):
            if clean() and topology() == before:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("network state differs after SIGKILL")
        request(url)
        print(
            "SIGKILL: no TCX links, no qdisc, no veth, no daer-owned sysctls; direct traffic works"
        )


if __name__ == "__main__":
    run(
        "target/release/daer",
        sys.argv[1],
        "https://example.com/",
        os.getenv("DAER_E2E_NODE"),
    )
