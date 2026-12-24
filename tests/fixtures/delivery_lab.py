# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable REALITY node and HTTP origins on the far side of the WAN veth."""

import http.client
import json
import math
import os
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from delivery import command, run
from soak import busy, check, observe, sample

keys = dict(
    line.split(": ", 1)
    for line in command("xray", "x25519").splitlines()
    if ": " in line
)
client = str(uuid.uuid4())
cert = Path("tests/fixtures").resolve()


def inbound(port, security, settings, account):
    return {
        "listen": "192.0.2.2",
        "port": port,
        "protocol": "vless",
        "settings": {"clients": [account], "decryption": "none"},
        "streamSettings": {
            "network": "tcp",
            "security": security,
            security + "Settings": settings,
        },
    }


tls = {
    "alpn": ["h2", "http/1.1"],
    "certificates": [
        {
            "certificateFile": str(cert / "reality_dest_chain.pem"),
            "keyFile": str(cert / "reality_dest_key.pem"),
        }
    ],
}
reality = {
    "dest": "192.0.2.2:8444",
    "serverNames": ["reality-interop.test"],
    "privateKey": keys["PrivateKey"],
    "shortIds": ["01020304"],
}
node = {
    "inbounds": [
        inbound(8444, "tls", tls, {"id": str(uuid.uuid4())}),
        inbound(8443, "reality", reality, {"id": client, "flow": "xtls-rprx-vision"}),
    ],
    "outbounds": [
        {
            "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow", "ip": ["192.0.2.2/32"]}]},
        }
    ],
}
Path("/run/node.json").write_text(json.dumps(node))
public = keys["Password (PublicKey)"]
Path("/run/test.toml").write_text(f'''wan-interface = ["wan"]
disable-waiting-network = true
[[node]]
name = "lab"
type = "vless"
server = "192.0.2.2"
port = 8443
uuid = "{client}"
flow = "xtls-rprx-vision"
[node.security]
type = "reality"
sni = "reality-interop.test"
public-key = "{public}"
short-id = "01020304"
[[election]]
name = "proxy"
type = "manual"
node = "lab"
[routing]
default = "direct"
[[routing.rule]]
name = "measured"
match = "dport(8080)"
action = "proxy"
''')


def load_test():
    def fetch(_):
        started = time.monotonic_ns()
        connection = http.client.HTTPConnection("192.0.2.2", 8080, timeout=8)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            if response.status != 200 or not response.read():
                raise RuntimeError("incomplete response")
        finally:
            connection.close()
        return (time.monotonic_ns() - started) / 1e6

    time.sleep(11)
    base = sample()
    if base["map_errors"] is None:
        raise RuntimeError("missing telemetry")
    latencies = []
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=6) as pool:
        for _ in range(3):
            latencies.extend(pool.map(fetch, range(100)))
            check(base, sample(), 256 * 1024, 512)
    elapsed = time.monotonic() - started
    latencies.sort()
    report = {
        f"p{p}_ms": round(latencies[math.ceil(len(latencies) * p / 100) - 1], 2)
        for p in (50, 95, 99)
    }
    report["requests_per_second"] = round(len(latencies) / elapsed, 2)
    print(json.dumps(report), flush=True)
    time.sleep(11)
    end = sample()
    check(base, end, base["rss_kib"] + 64 * 1024, base["fds"] + 2)
    if busy(end) or end["accepted"] - base["accepted"] != 300:
        raise RuntimeError((base, end))
    print("300 proxy requests drained", base, end, flush=True)
    seconds = int(os.getenv("DAER_LAB_SECONDS", "0"))
    if seconds:

        def traffic(deadline):
            # One new end-to-end Vision connection per second. Keep long runs finite.
            for _ in range(60):
                if time.monotonic() >= deadline:
                    break
                fetch(None)
                time.sleep(min(1, max(0, deadline - time.monotonic())))

        observe(seconds, 256, 512, 64, 15, traffic)


children = []
try:
    for args in [["xray", "run", "-c", "/run/node.json"]] + [
        ["python3", "-m", "http.server", port, "--directory", "/run/www"]
        for port in ("8080", "8081")
    ]:
        Path("/run/www").mkdir(exist_ok=True)
        children.append(
            subprocess.Popen(
                ["ip", "netns", "exec", "origin", *args], stderr=subprocess.DEVNULL
            )
        )
    for _ in range(50):
        if all(
            ":" + str(port) + " "
            in command("ip", "netns", "exec", "origin", "ss", "-lnt")
            for port in (8443, 8080, 8081)
        ):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("lab listeners failed")
    run(
        "target/debug/daer",
        "/run/test.toml",
        "http://192.0.2.2:8080/",
        "lab",
        "http://192.0.2.2:8081/",
        load_test,
    )
finally:
    for child in children:
        child.kill()
        child.wait(timeout=5)
