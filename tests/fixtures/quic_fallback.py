# SPDX-License-Identifier: AGPL-3.0-only
"""Browser fallback experiment for ADR-0059 (loopback) and ADR-0060 (isolated redirect)."""

import argparse
import asyncio
import base64
import hashlib
import json
import random
import re
import socket
import ssl
import statistics
import subprocess
import tempfile
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol
from aioquic.asyncio.server import QuicServer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class WarmOrigin(QuicConnectionProtocol):
    """A separate origin proves that HTTP/3 worked before the measured request."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)

    def quic_event_received(self, event):
        for request in self.http.handle_event(event):
            if isinstance(request, HeadersReceived):
                self.http.send_headers(request.stream_id, [
                    (b":status", b"200"), (b"content-type", b"text/javascript"),
                    (b"timing-allow-origin", b"*"),
                ])
                self.http.send_data(request.stream_id, b"window.warmed=true", end_stream=True)
                self.transmit()


def certificate(root):
    # Pin only the temporary certificate's public key inside the disposable profile.
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], input=data, capture_output=True,
                              check=True, timeout=10).stdout

    cert, key = root / "cert", root / "key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=bench.test",
            "-addext", "subjectAltName=DNS:bench.test")
    pem = openssl("x509", "-in", cert, "-pubkey", "-noout")
    der = openssl("pkey", "-pubin", "-outform", "der", data=pem)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    quic = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    quic.load_cert_chain(cert, key)
    return tls, quic, pin


PAGE = b"""<html><link rel="icon" href="data:,">%s<script>
document.write('<img src="/sample">');
onload = () => {
  const entries = performance.getEntriesByType('resource');
  const warm = entries.find(e => e.name.endsWith('/warm'));
  const r = entries.find(e => e.name.endsWith('/sample'));
  document.title = [warm?.nextHopProtocol || 'cold', r.nextHopProtocol,
                    r.responseStart - r.startTime].join(',');
};
</script></html>"""


async def sample(args, tls, pin, warm_port, mode):
    async def respond(reader, writer):
        try:
            headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
            first = headers.startswith(b"GET / ")
            alt = f'Alt-Svc: h3=":{port}"; ma=60\r\n' if first and mode != "base" else ""
            body = PAGE % script if first else b"OK"
            writer.write((f"HTTP/1.1 200 OK\r\n{alt}Content-Type: text/html\r\n"
                          f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            # Chrome may close a speculative TCP connection before sending a request.
            return
        finally:
            writer.close()

    host = args.host
    address = f"[{host}]" if ":" in host else host
    script = (f'<script src="https://bench.test:{warm_port}/warm"></script>'.encode()
              if warm_port else b"")
    async with await asyncio.start_server(respond, host, 443 if args.redirect else 0, ssl=tls) as server:
        port = server.sockets[0].getsockname()[1]
        # Reserve the matching UDP port, then release it only in the unreachable arm.
        with socket.socket(server.sockets[0].family, socket.SOCK_DGRAM) as sink, \
                tempfile.TemporaryDirectory(dir=args.profile_parent) as profile:
            sink.bind((host, port))
            if mode == "reject" and not args.redirect:
                sink.close()
            log = Path(profile) / "netlog.json"
            cmd = [args.browser, "--headless", "--no-first-run", "--disable-background-networking",
                   "--no-proxy-server", "--enable-quic", f"--user-data-dir={profile}",
                   f"--log-net-log={log}", f"--ignore-certificate-errors-spki-list={pin}",
                   f"--host-resolver-rules=MAP bench.test {address}, MAP * ~NOTFOUND"]
            if warm_port:
                cmd.append(f"--origin-to-force-quic-on=bench.test:{warm_port}")
            cmd += ["--dump-dom", f"https://bench.test:{port}/"]
            result = await asyncio.to_thread(subprocess.run, cmd, capture_output=True,
                                             timeout=12, check=True)
            title = re.search(rb"<title>(cold|h3),http/1.1,([\d.]+)</title>", result.stdout)
            if not title or (title[1] == b"h3") != bool(warm_port):
                raise RuntimeError("unexpected warm-up or measured transport")
            data = json.loads(log.read_text())
            types = data["constants"]["logEventTypes"]
            refused = any(e["type"] in (types["UDP_SEND_ERROR"], types["UDP_RECEIVE_ERROR"])
                          and e.get("params", {}).get("net_error") == -102 for e in data["events"])
            if refused != (mode == "reject"):
                raise RuntimeError("missing or unexpected UDP connection refusal")
            if mode != "reject" or args.redirect:
                sink.setblocking(False)
                try:
                    packet = sink.recv(65535)
                except BlockingIOError:
                    packet = b""
                expect_udp = mode == "drop" and not args.redirect
                if (expect_udp and len(packet) < 1200) or (not expect_udp and packet):
                    raise RuntimeError("unexpected UDP traffic at the measured origin")
            return round(float(title[2]), 3)


async def main(args):
    with tempfile.TemporaryDirectory() as root:
        tls, quic, pin = certificate(Path(root))
        transport, server = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: QuicServer(configuration=quic, create_protocol=WarmOrigin),
            local_addr=(args.host, 0))
        try:
            warm_port = transport.get_extra_info("sockname")[1]
            rng = random.Random(59)
            for state, port in [("cold", None), ("warm", warm_port)]:
                modes = [args.redirect] if args.redirect else ["base", "drop", "reject"]
                timings = {mode: [] for mode in modes}
                for _ in range(args.rounds):
                    for mode in rng.sample(modes, len(modes)):
                        timings[mode].append(await sample(args, tls, pin, port, mode))
                for mode, values in timings.items():
                    print(json.dumps(dict(host=args.host, state=state, mode=mode,
                                          median_ms=statistics.median(values), samples_ms=values)),
                          flush=True)
        finally:
            server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", default="google-chrome")
    parser.add_argument("--profile-parent", type=Path)
    parser.add_argument("--host", choices=["127.0.0.1", "::1", "192.0.2.2", "2001:db8:1::2"], default="127.0.0.1")
    parser.add_argument("--redirect", choices=["drop", "reject"],
                        help="test an isolated daer redirect to this origin on port 443")
    parser.add_argument("--rounds", type=int, default=10)
    options = parser.parse_args()
    if bool(options.redirect) != (options.host in ("192.0.2.2", "2001:db8:1::2")):
        parser.error("redirect mode requires the isolated test origin address")
    if not 1 <= options.rounds <= 100:
        parser.error("rounds must be between 1 and 100")
    asyncio.run(main(options))
