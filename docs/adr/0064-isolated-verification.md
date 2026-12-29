---
id: ADR-0064
title: "Separate isolated datapath verification from live proxy observations"
status: accepted
date: 2026-12-29
scope: [verification/isolation, outbound/health]
supersedes: []
superseded_by: []
---

# 0064. Separate isolated datapath verification from live proxy observations

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0007](0007-verification.md), [ADR-0046](0046-resource-election-model.md), [ADR-0059](0059-datagram-admission.md), [ADR-0063](0063-local-netune-worktree.md)

## Context

A running transparent proxy can intercept an unmarked diagnostic. A successful
HTTPS request through a QUIC transport only demonstrates a working stream.
Neither observation establishes delivery of an application datagram.

## Decision

Reuse the kernel and ingress tests, filters and namespace bootstrap from xtask
in an offline KVM guest. Build on the host as the caller. The guest receives
selected tools, matching kernel modules, binaries and BPF objects in a temporary
initramfs. It has no NIC, shared host mount or subscription. Fail on a missing
completion marker, an empty run, a reported skip, a panic or timeout.

Observe external nodes separately. Report socket marking and potential local
interception in batch probe JSON. A URL election may also require an explicit
`udp-dns` list. In that case a 2xx response and a matching DNS response from
at least one target through the same node are both required. Apply destination
admission before dialing and keep HTTP latency as the ranking sample. A direct
UDP retry would incorrectly admit a node. Omission keeps stream-only semantics.

## Negative Knowledge & Discarded Alternatives

- A process in a separate worktree shares host routing. User-mode NAT can still
  send traffic through the host proxy. Neither proves independent egress.
- Disabling TLS verification to make a probe pass hides a trust problem.
- A public node cannot replace a reproducible interop fixture and negative controls.

## Consequences

The offline gate requires KVM and a trusted kernel with matching modules. It can
exercise early boot when the monotonic clock has advanced only seconds. Seed
relative timestamps without underflow. DNS reachability proves a datagram round
trip to a specified endpoint. It cannot certify every UDP destination or QUIC
application. See [the verification guide](../dev/guides/cross-repository-debugging.md).
