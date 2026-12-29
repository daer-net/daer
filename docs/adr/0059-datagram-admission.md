---
id: ADR-0059
title: "Decide datagram admission after node selection and keep denials separate from failures"
status: accepted
date: 2026-12-24
scope: [control-plane/routing, outbound/protocols, data-path/relay, observability]
supersedes: []
superseded_by: []
---

# 0059. Decide datagram admission after node selection and keep denials separate from failures

- Status: Accepted
- Date: 2026-12-24
- Deciders: daer maintainers
- Related: [ADR-0028](0028-protocol-layering.md), [ADR-0040](0040-typed-diagnostic-plane.md), [ADR-0051](0051-datagram-relay-is-transport-only.md), [ADR-0054](0054-transparent-dns-interception.md)

## Context

A single election can select a Vision node that declines UDP/443, a SOCKS5 node
that carries it, or an HTTP CONNECT node that lacks UDP support. A route identifies
the election. Only its selected node can answer the destination-specific question.
A protocol denial says nothing about node health. A missing capability needs an
operator-visible failure.

## Decision

1. The control plane evaluates the route. A rule block yields a successful
   `DatagramAction::Drop`, including the block check before local DNS interception.
   Direct traffic bypasses node admission. DNS can return a stateless `Reply`.
2. For an election, select once. The node reports `DatagramAdmission<T>`, a
   dependency-free value in `daer-primitives`. Only `Forward` contains a connector.
   `Denied` requests `Reject` under [ADR-0060](0060-udp-rejection-feedback.md). `Unsupported` yields a persistent
   failure. A denial never triggers re-election or passive cooldown.
3. The VLESS implementation owns the single port predicate. Ordinary Vision denies
   every UDP payload addressed to port 443. The client opt-in
   `xtls-rprx-vision-udp443` admits it. Both variants send the Vision addon and
   carry admitted datagrams in XUDP over a dedicated mux stream. A raw connector
   checks its actual authority again because callers can reuse it for a different
   destination. Classic VLESS retains length-prefixed UDP framing.
4. The control plane records the denial source in `flow.datagram_policy_drop`.
   The relay executes `Session`, `Reply`, `Reject` or `Drop`. It counts each intentional drop
   in `dropped_policy`, including cache hits. The error channel explicitly distinguishes
   persistent and transient failures. Diagnostic codes never determine either action
   or retry behavior.
5. Cache drops and persistent failures by both socket addresses and an opaque
   generation and selection revision. A reload, successful override or reset,
   probe change of best node, or entry into passive cooldown invalidates old
   refusals. Use a bounded lifetime for other changes, including time-based cooldown
   expiry. Existing live sessions retain their chosen connector.
6. [Offline inspection](0016-cli-route-and-probe.md) uses the same UDP predicate
   mask for the verdict and trace. The node identity and admission check use the
   same selected dialer, even for a random election. The CLI only renders the
   control plane's outcome.

## Negative Knowledge & Discarded Alternatives

- A hidden UDP/443 routing rule would also intercept direct traffic and nodes that
  permit the port. It would force the kernel policy to predict runtime elections.
- Converting an intentional denial into a dial error and inspecting its diagnostic
  code in the daemon couples traffic handling to the log vocabulary.
- A cache keyed only by client IP and destination suppresses independent flows
  that can match different source-port or domain rules.
- A silent drop provides no guarantee of immediate TCP fallback. An ordinary UDP
  reply cannot express an ICMP error. The private ingress can optionally supply
  evidence for one bounded response under [ADR-0060](0060-udp-rejection-feedback.md).

## Consequences

The relay stays transport-only under [INV-RELAY-01](../dev/standards/registry.md).
The kernel routing program and the offline route verdict remain independent of
runtime node selection. No new configuration key or netune API is required.

The control test `datagram_admission_follows_the_selected_node_without_changing_the_route`
holds the verdict constant across three nodes. Relay tests give transient and persistent
failures the same diagnostic code and verify different retry behavior. The Xray layer
matrix exercises ordinary Vision, the UDP/443 opt-in and classic VLESS with a pending
receive before sending.

## Loopback evidence motivating active feedback

A controlled [Chrome experiment](../dev/guides/testing.md#quic-fallback-experiment) on
2026-12-24 measured the delay from requesting a subresource to its first response
byte. Each cell is the median in milliseconds across ten fresh profiles with
Google Chrome 159.0.8154.112 on Linux. The final request used HTTP/1.1 over TLS.
The initial page advertised an HTTP/3 alternative except in the baseline.

| Loopback | Prior HTTP/3 success in profile | Baseline | Silent UDP sink | Closed UDP port |
| --- | --- | ---: | ---: | ---: |
| IPv4 | No | 1.85 | 2.85 | 2.95 |
| IPv4 | Yes | 1.35 | 303.15 | 2.75 |
| IPv6 | No | 2.20 | 2.65 | 3.25 |
| IPv6 | Yes | 1.65 | 303.75 | 2.55 |

The closed port produced a browser-visible refusal. After a successful HTTP/3
request to a separate origin it removed about 300 ms of waiting in this fixture.
Fresh profiles without that request showed no median improvement. A benefit is
plausible for clients that already expect QUIC to work. This experiment measures
neither YouTube playback nor the behavior of a deployed transparent proxy.

The real redirect experiment and the limits on enabling active rejection are
recorded in [ADR-0060](0060-udp-rejection-feedback.md). Explicit rule blocks
remain silent. Protocol denials are silent by default.
