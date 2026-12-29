# SPDX-License-Identifier: AGPL-3.0-only
"""Observe a live daemon under externally supplied traffic, including a quiet drain."""

import argparse
import json
import socket
import time
from pathlib import Path


def sample():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect("/run/daer/status.sock")
        client.sendall(b'{"v":1,"method":"status.snapshot"}\n')
        with client.makefile("rb") as stream:
            envelope = json.loads(stream.readline())
    if not envelope.get("ok"):
        raise RuntimeError(f"status.snapshot failed: {envelope.get('error')}")
    status = envelope["result"]
    proc = Path("/proc") / str(status["pid"])
    flows = status["flows"]
    udp = status["datagram"]
    if not status["datapath"]["attached"] or not udp:
        raise RuntimeError("incomplete datapath")
    maps = set()
    descriptors = list((proc / "fdinfo").iterdir())
    for info in descriptors:
        try:
            for line in info.read_text().splitlines():
                if line.startswith("map_id:"):
                    maps.add(int(line.split()[1]))
        except FileNotFoundError:  # transient flow socket
            continue
    if not maps:
        raise RuntimeError("no map descriptors")
    capacity = status["capacity"]
    resources = capacity["process"]
    if resources["rss_kib"] is None or resources["fds"] is None:
        raise RuntimeError("missing native process metrics")
    return {
        "run": status["run_id"],
        "uptime": status["uptime_secs"],
        "maps": sorted(maps),
        "rss_kib": resources["rss_kib"],
        "fds": resources["fds"],
        "udp_workers": capacity["udp"]["workers"]["current"],
        "dns_workers": sum(
            worker["current"] for worker in (capacity["dns"] or {}).values()
        ),
        "tcp": flows["in_flight"],
        "udp": udp["active_sessions"],
        "accepted": flows["accepted"],
        "udp_bytes": udp["to_client"],
        "errors": flows["panicked"]
        + flows["exhausted"]
        + flows["failed"]
        + udp["dropped_full"]
        + udp["dropped_failed"]
        + udp["reject_failed"]
        + status["event_counters"].get("flow.hysteria_reply_queue_full", 0),
        "map_errors": capacity["bpf_failures"],
    }


def busy(sample):
    return any(sample[key] for key in ("tcp", "udp", "udp_workers", "dns_workers"))


def check(base, current, rss_kib, fd_limit):
    if any(
        current[key] != base[key] for key in ("run", "maps", "errors", "map_errors")
    ):
        raise RuntimeError("restart, changed maps or increased failure counters")
    if current["rss_kib"] > rss_kib or current["fds"] > fd_limit:
        raise RuntimeError("resource budget exceeded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=86400)
    parser.add_argument("--rss-mib", type=int, required=True)
    parser.add_argument("--fd-limit", type=int, required=True)
    parser.add_argument("--growth-mib", type=int, required=True)
    parser.add_argument("--drain", type=int, default=300)
    args = parser.parse_args()
    if min(vars(args).values()) <= 0:
        parser.error("all limits must be positive")
    observe(args.seconds, args.rss_mib, args.fd_limit, args.growth_mib, args.drain)


def observe(seconds, rss_mib, fd_limit, growth_mib, drain, load=None):
    base = sample()
    if base["map_errors"] is None or busy(base):
        raise RuntimeError(
            "start after warmup with live telemetry and drained sessions"
        )
    start = time.monotonic()
    previous = base
    print(json.dumps(base), flush=True)
    for offset in range(60, seconds + 60, 60):
        elapsed = min(offset, seconds)
        deadline = start + elapsed
        if load:
            load(deadline)
        time.sleep(max(0, deadline - time.monotonic()))
        current = sample()
        print(json.dumps(current), flush=True)
        check(base, current, rss_mib * 1024, fd_limit)
        if current["uptime"] <= previous["uptime"] or (
            current["accepted"] == previous["accepted"]
            and current["udp_bytes"] == previous["udp_bytes"]
        ):
            raise RuntimeError("stale status or interval without traffic")
        previous = current
    print("load window complete, stop traffic for drain", flush=True)
    time.sleep(drain)
    end = sample()
    print(json.dumps(end), flush=True)
    check(
        base,
        end,
        min(rss_mib * 1024, base["rss_kib"] + growth_mib * 1024),
        base["fds"],
    )
    if busy(end) or end["uptime"] <= previous["uptime"]:
        raise RuntimeError("stale or undrained")
    print("24h observation passed" if seconds >= 86400 else "short observation only")


if __name__ == "__main__":
    main()
