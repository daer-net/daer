---
id: ADR-0060
title: "Bind UDP rejection feedback to the original redirected packet"
status: accepted
date: 2026-12-24
scope: [data-path/ingress, kernel/abi, control-plane/routing, observability]
supersedes: []
superseded_by: []
---

# 0060. Bind UDP rejection feedback to the original redirected packet

- Status: Accepted
- Date: 2026-12-24
- Deciders: daer maintainers
- Related: [ADR-0021](0021-kernel-abi-single-source.md), [ADR-0038](0038-private-ingress-network-namespace.md), [ADR-0051](0051-datagram-relay-is-transport-only.md), [ADR-0059](0059-datagram-admission.md)

## Context

An application that recently succeeded with HTTP/3 can spend hundreds of
milliseconds waiting for a UDP path that the selected Vision node will decline.
A UDP listener has the payload and endpoint pair. Returning an error to one
connected socket also requires evidence of the invoking packet. A rule block
must remain silent, including when the kernel delegates evaluation to userspace.

## Decision

1. Preserve a single admission decision. A protocol denial produces
   `DatagramAction::Reject`. A rule block produces `Drop`. Both count as policy
   drops. The negative cache stores only the drop, so a retransmission cannot
   replay feedback. A send error never opens a session, changes the election,
   triggers cooldown or retries the datagram.
2. Enable feedback explicitly at startup with `daer run --udp-reject`. Keep the
   shipped unit's capabilities unchanged. An explicit request requires both
   marked host sockets, the matching object and `SO_RCVMARK`. Initialization
   failure stops startup. A reload preserves sockets and rate limits.
3. The private peer captures fixed IP and UDP headers for the configured capture
   port (HTTPS). This is an evidence filter. It cannot block, infer QUIC, choose
   a node or issue a response. The port comes from the shared HTTPS constant.
   Zero disables capture. The kernel still delivers the UDP datagram normally.
4. After a successful insert into an unpinned 1,024-entry LRU, the private skb
   mark carries a sequence number. The private route matches the input interface.
   The mark stays inside this namespace and has no role in outbound routing.
   A collision, missing mark, eviction, invalid age or lookup failure cannot
   authorize feedback. Compare the original addresses, ports, family, protocol
   and lengths with the UDP delivery. Only a move-only receipt for this delivery
   can request a response. The lookup expires after one second on the boot clock.
5. Send port unreachable through a nonblocking host socket with the daemon
   mark and `MSG_DONTROUTE`. This targets local and directly connected clients.
   Linux supplies the outer IP header, source address and ICMPv6 checksum.
   IPv4 uses type 3 code 3, IPv6 type 1 code 4. Limit the full packet to
   [576 bytes for IPv4](https://www.rfc-editor.org/rfc/rfc1812#section-4.3.2.3)
   and [1,280 bytes for IPv6](https://www.rfc-editor.org/rfc/rfc4443#section-2.4).
   Quote the saved headers and the corresponding bytes of the received payload.
   The map stores no application data.
6. Decline feedback for IPv4 options or fragments, IPv6 extension headers,
   non-unicast or scoped endpoints, zero ports and payloads below 512 bytes.
   The minimum bounds the largest possible growth to 48 bytes on at least 560
   bytes for IPv6. It is a feedback threshold, independent of admission.
   In each fixed one-second window allow eight submissions per source address
   and 128 across both families. At most 128 addresses can occupy a window.
   A boundary can admit two consecutive bursts. Operators should still enforce
   source validation on their LAN.

## Negative Knowledge & Discarded Alternatives

- A static port reject would also break direct traffic, other nodes and the
  Vision UDP/443 opt-in. A second election to decide feedback could disagree
  with the first. Inferring the decision from logs would couple control to
  diagnostic wording.
- A private nftables input reject matched four packets in the isolated fixture.
  Only local IPv6 received the error. No IPv4 error appeared on the veth, and
  the IPv6 link-local source could not reach the LAN client. Adding a private
  ULA recovered LAN IPv6 alone. NFQUEUE would also add queueing and verdict
  handling to admitted traffic.
- A tuple-only cache can quote the wrong packet after a retry. Reconstructing
  an IP header from socket addresses loses original fields. Delivering an
  empty UDP reply would expose invalid application data.
- Administrative prohibition describes filtering. A separate Linux control
  returned `EHOSTUNREACH` for IPv4 and `EACCES` for IPv6. Chrome reported
  different errors on the two families. Port unreachable consistently exposed
  `ECONNREFUSED` for the unavailable UDP service. This is a local proxy decision
  and makes no claim about the remote server's reachability.

## Consequences

The baseline needs no new privilege. Opting in adds `CAP_NET_RAW` and a header
copy and map update on matching redirected packets, including admitted ones.
Host filtering, routing and client behavior can prevent useful feedback.
The status counters separate submitted, suppressed and failed requests.
Only client observations establish delivery.

### Verification

The [isolated experiment](../dev/guides/testing.md#udp-rejection-through-the-real-redirect)
used Linux 6.18.44, the compiled TCX object, a private ingress and Google Chrome
for Testing 161.0.8219.4. Each cell is the median of five fresh profiles in
milliseconds from subresource request to first response byte over HTTP/1.1
with TLS. Warm profiles first completed HTTP/3 on a separate origin.
The UDP sink stayed bound in both arms. Chrome NetLog reported a UDP refusal
in the active arm. The four warm paths consistently saved about 350 ms.
Cold measurements varied in both directions.

| Client | Cold silent | Cold active | Warm silent | Warm active |
| --- | ---: | ---: | ---: | ---: |
| Local IPv4 | 5.6 | 7.0 | 356.5 | 3.8 |
| Local IPv6 | 8.0 | 5.9 | 355.5 | 8.7 |
| LAN IPv4 | 4.4 | 9.2 | 355.4 | 7.6 |
| LAN IPv6 | 5.0 | 5.1 | 355.5 | 6.1 |

The socket tests check adjacent ports, retries, explicit blocks, short packets
and the disabled mode. Packet capture showed local errors on loopback and
LAN errors on the client interface. These results cover a controlled Linux
topology and one browser build. They do not predict playback latency, behavior
behind another router or a universal advantage from disabling QUIC.

The feedback matrix passed on both the 6.18.44 guest and Debian's
6.12.117 cloud kernel. The first guest lacked `/sys/kernel/btf/vmlinux`.
Two separate kernel checks failed there with both the original and revised
objects (the datapath test program verifier and cgroup process-name lookup).
The Debian guest with kernel BTF passed both checks, including all 60 datapath
cases. A successful UDP matrix alone does not establish process-name routing.
