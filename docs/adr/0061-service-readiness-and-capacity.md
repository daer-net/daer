---
id: ADR-0061
title: "Supervise required listeners and bound work at admission"
status: accepted
date: 2026-12-24
scope: [control-plane/lifecycle, data-path/ingress, dns/server, observability]
supersedes: []
superseded_by: []
---

# 0061. Supervise required listeners and bound work at admission

- Status: Accepted
- Date: 2026-12-24
- Deciders: daer maintainers
- Related: [ADR-0007](0007-verification.md), [ADR-0051](0051-datagram-relay-is-transport-only.md), [ADR-0060](0060-udp-rejection-feedback.md)

## Context

Holding TCP port 53, UDP port 53 or both used to yield a successful systemd readiness
notification. The bind ran in a detached startup task. The transparent UDP loop could
also fail while the TCP loop continued and the watchdog kept firing. A peer limit alone
left local DNS replies and asynchronous upstream writes free to accumulate.

## Decision

The DNS server acquires both sockets before returning them to the CLI. The CLI owns
the DNS task set and the systemd notification lifecycle. A configured explicit DNS
listener is mandatory. Interception alone requires no port 53 listener. Datapath
attachment still requires both transparent transports. Control supervises TCP and
UDP concurrently. An unexpected return, panic or socket failure of a required loop
ends service. Requested shutdown stops ingress and drains established TCP flows.

The component holding the resource enforces its limit. A supervisor reserves a slot
atomically before spawning a TCP flow. Each DNS listener stops accepting work at
capacity, with a deadline on each TCP framing operation. The datagram loop owns
short-lived work in a bounded task set independent of the peer table. Cancelling
the owner cancels those tasks. Overload contributes to exhaustion or drop counters.
It cannot request ICMP feedback. The event writer serializes rotation in the same
critical section as record output.

Signal registration precedes `daemon.listening`. A reload requested at that point
can wait for startup to finish safely. Use `daemon.ready` or systemd readiness to
decide when to send traffic.

Each listener reports the length of its own task set through
[`daer-observe`](../../crates/daer-observe/src/capacity.rs). This includes completed
tasks awaiting collection. A transition to full counts once. DNS pauses admission
while full, whereas the datagram loop records each rejected operation by cause.
Dropping the listener clears its current gauge. A shared admission pool would let
a burst on one transport consume the capacity of another. The shared instrumentation
has no authority to schedule work, reject packets or change limits.

## Negative Knowledge & Discarded Alternatives

A sleep before readiness races the scheduler. Waiting for both relays to finish can
hide a dead transport indefinitely. Detaching packet tasks or acquiring permits inside
already spawned tasks leaves task allocation unbounded. Restarting only one half
would require republishing socket FDs and synchronizing the kernel generation with
the replacement listener. A supervised process restart keeps one ownership boundary.

## Consequences

A bind conflict prevents startup. Failures after readiness trigger the unit's restart
policy. Capacity limits bound concurrent work and can shed legitimate bursts.
They provide no throughput guarantee. The current event file rolls over and older
records age out. The status and incident commands read the current generation.

### Verification

[DNS conflicts](../../tests/fixtures/readiness.py) exercise the notification socket.
[Relay supervision](../../crates/daer-control/src/daemon.rs) injects early returns
and errors with a normal shutdown control. [Admission](../../crates/daer-relay/src/supervise.rs)
and [blocked replies](../../crates/daer-relay/src/relay/datagram/tests.rs) check
saturation and reuse. [Release evidence](../dev/production-readiness.md) distinguishes
isolated tests from target-host acceptance.
