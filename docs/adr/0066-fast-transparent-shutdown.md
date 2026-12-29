---
id: ADR-0066
title: "Immediate datapath teardown, single-pass gen1 startup, and unified private-ingress lifecycle"
status: accepted
date: 2026-12-29
scope: [control-plane/lifecycle, control-plane/ingress, systemd/packaging, cli/surface]
supersedes: []
superseded_by: []
amends: [ADR-0013, ADR-0038, ADR-0042]
---

# 0066. Immediate datapath teardown, single-pass gen1 startup, and unified private-ingress lifecycle

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0004](0004-routing-epochs.md), [ADR-0013](0013-datapath-state-ownership.md), [ADR-0038](0038-private-ingress-network-namespace.md), [ADR-0042](0042-tcx-only-linux-6-6.md), [ADR-0056](0056-single-instance-ingress-ownership.md), [ADR-0067](0067-shared-zero-copy-rule-indices.md)

## Context

`systemctl restart daer` routinely took ~5.5 seconds on an active host, and even after
removing the 5-second drain wait, daemon stop + start still spent unnecessary wall time on
redundant startup builds and teardown subprocesses.

Profiling live journal timestamps and inspecting the lifecycle implementation exposed four
structural causes:

1. **Five-second shutdown drain blackhole**: `install/daer.service` passed
   `--shutdown-timeout 5` and `daer run` defaulted to `10s`. On `SIGTERM`, the accept
   loop stopped immediately while the eBPF datapath remained attached and `run()` waited
   for every in-flight flow to close. On any active desktop or gateway holding long-lived
   multiplexed streams (HTTP/2, WebSocket, SSE, SSH), `in_flight` remained non-zero for
   the entire timeout (`101 -> 101`, `drained = false`), guaranteeing a full 5 s stall on
   every restart while new connections redirected into the stopped listener were
   blackholed.
2. **Dead teardown work on dying kernel objects & obsolete classic-TC detach**:
   - `Sysctl::drop` spawned 8 `setns` threads and wrote back 14 `/proc/sys` entries on
     `daer0` and `daer0ns` immediately before `IngressNamespace::drop` destroyed both.
   - `RouteTable::drop` spawned `ip -n daer0ns` subprocesses to delete `table 2023` rules
     and routes inside `daer0ns` milliseconds before `IngressNamespace::drop` destroyed the
     entire namespace.
   - `Attached::drop` spawned a `setns(daer0ns)` thread to detach `peer_link` — a remnant
     from pre-[ADR-0042](0042-tcx-only-linux-6-6.md) classic netlink `cls_bpf`. Under TCX,
     every link is an fd-owned `bpf_link` detached directly by `close(2)`.
   - `delete_device_if_exists` and `remove_ingress_namespace` forked `ip link del` and
     `ip netns del` subprocesses during shutdown.
3. **Fragmented private-ingress ownership and serial subprocess startup**:
   - `IngressNamespace::create` forked `ip netns add` and `ip link set lo up`;
     `ifindex`/`interface_exists`/`link_mac` forked `ip link show`; `PreparedIngress` and
     `datapath::attach` split `daer0ns` setup across 9+ sequential `ip` invocations and
     ~12 `setns` threads; TCP and UDP listeners bound in two separate `setns` threads.
4. **Redundant `gen1 -> gen2` double build on startup ([ADR-0013](0013-datapath-state-ownership.md) debt)**:
   - `daer run` built `gen1` without a `KernelObserver`, attached eBPF to obtain
     `Attached::observer()`, and immediately threw `gen1` away to compile `gen2` via
     `daemon.reload()`. Every startup paid twice for router compilation and dialer/election
     construction, and emitted `daemon.datapath_rebuilt` for a workaround that only existed
     because listener binding and generation compilation were coupled in `Daemon::bind_in`.

Meanwhile, zero-downtime configuration, rule-set, and subscription updates are already owned
by `SIGHUP` (`systemctl reload daer`, [ADR-0004](0004-routing-epochs.md)), which keeps live
flows completely undisturbed.

## Decision

1. **Default `--shutdown-timeout` is `0` (immediate teardown)**:
   `DEFAULT_SHUTDOWN_TIMEOUT_SECS` becomes `0`, and `install/daer.service` drops
   `--shutdown-timeout 5` with `TimeoutStopSec=10`. When `shutdown_timeout` is zero,
   `daer run` skips the drain timer, marks the supervisor shutting down, and immediately
   detaches the eBPF datapath and tears down `daer0ns`. Operators who explicitly require a
   bounded drain may still pass `--shutdown-timeout <SECONDS>`.
2. **Single-pass startup generation on `gen1` (Break Clean on ADR-0013 `gen2` rebuild)**:
   - `CompiledRouting::compile` validates and lowers routing rules (and produces the kernel
     `Policy`) before mutating any kernel state.
   - `BoundListeners::bind` binds both TCP and UDP transparent sockets inside `daer0ns` in a
     single `setns(2)` thread.
   - `datapath::attach` publishes those listeners and the compiled kernel policy and returns
     `Attached` (carrying `KernelObserver`).
   - `Daemon::from_bound_compiled` constructs `gen1` **once**, already wired with
     `Some(attached.observer())` (or `None` under `--no-datapath`). Both datapath and
     `--no-datapath` runs now start on `gen1`, and the first `SIGHUP` publishes `gen2`.
   - The obsolete `daemon.datapath_rebuilt` and `daemon.datapath_rebuild_failed` catalog
     events are removed.
3. **Unified `PreparedIngress` ownership with minimal batched startup**:
   - `IngressNamespace::create` creates `/run/netns/daer0ns` directly via
     `unshare(CLONE_NEWNET)` + `mount("/proc/thread-self/ns/net", ..., MS_BIND)` (symmetric
     with `umount2(MNT_DETACH)` + `unlink(2)` on teardown, zero `ip netns` subprocesses).
   - `PreparedIngress::prepare` owns the complete private-ingress topology:
     - host veth creation + `daer0` up in one `ip -batch -` invocation, host `daer0` sysctls
       via direct `/proc/sys` writes, and best-effort host IPv6 link-local next hop;
     - one `setns(2)` thread to read `daer0peer`'s MAC (`SIOCGIFHWADDR`) and write all 8
       `daer0ns` sysctls;
     - one `ip -n daer0ns -4 -batch -` and one best-effort `ip -n daer0ns -6 -batch -`
       installing `lo` up, `daer0peer` up, addresses, return routes, permanent neighbors, and
       `iif daer0peer -> table 2023 -> local default dev lo` policy routing.
   - `interface_exists`, `ifindex`, and `link_mac` query the calling namespace directly via
     `if_nametoindex(3)` and `SIOCGIFHWADDR` with zero subprocesses.
   - `RouteTable` is removed; `datapath::attach` owns solely eBPF loading, attachment, and
     map publication.
4. **Zero-subprocess, zero-`setns` teardown**:
   - `Attached::drop` and `peer_link` are removed: every TCX and cgroup link is an fd-owned
     `bpf_link` closed directly by dropping `aya::Ebpf` (declared before `_namespace` so
     links close before `daer0ns` drops).
   - `delete_device_if_exists` issues a direct 32-byte `RTM_DELLINK` netlink request by
     ifindex (falling back to `ip link del` only on unexpected netlink error).
   - `remove_ingress_namespace` calls `umount2(MNT_DETACH)` + `unlink(2)` directly; the
     kernel reclaims all `daer0ns` routes, policy rules, and sysctls atomically.
   - Obsolete teardown-failure events (`datapath.cleanup_failed`,
     `datapath.sysctl_restore_failed`, `datapath.peer_detach_failed`) are removed.

## Negative Knowledge & Discarded Alternatives

- **Switching `daer.service` from `Type=notify` to `Type=simple`**: rejected. Returning from
  `systemctl restart` before eBPF is attached and configuration is validated merely hides
  startup latency behind a race window and silently masks startup failures from dependent
  units.
- **Detaching eBPF before draining existing flows**: rejected. Established TPROXY sockets
  inside `daer0ns` depend on `wan_egress` TCX redirection for client-to-proxy packets;
  detaching eBPF breaks in-flight redirected TCP connections immediately, making a
  post-detach drain meaningless.
- **Keeping a 1–2 s default drain in `daer.service`**: rejected. Long-lived HTTP/2 and
  WebSocket connections still never close within 1–2 s, so every `systemctl restart`
  would still stall for the full timeout and blackhole new SYNs during that window.
- **Hand-rolling full RTNETLINK encoders for veth/addr/route/neigh/rule creation**: rejected
  under KISS/Occam's Razor. `RTM_DELLINK` by ifindex is 32 fixed bytes with zero netlink
  attributes; by contrast, constructing nested `IFLA_LINKINFO`/`VETH_INFO_PEER`,
  `RTM_NEWADDR`, `RTM_NEWROUTE`, `RTM_NEWNEIGH`, and `RTM_NEWRULE` messages (or importing a
  multi-crate netlink stack) adds substantial complexity to save ~4 ms over three batched
  `ip -batch` invocations.
- **Shrinking eBPF LRU map capacities (`conn_state_map`, etc.)**: rejected. Preallocated LRU
  capacities reflect gateway concurrency budgets and must not be traded away for restart
  micro-optimizations.

## Consequences

- `systemctl restart daer` achieves true sub-second full teardown + `Type=notify` startup
  (near the kernel BPF verifier + TCX/cgroup link lower bound), while preserving strict
  readiness guarantees.
- Both datapath and `--no-datapath` runs start cleanly on `gen1`, and `systemctl reload daer`
  (`SIGHUP`) remains the zero-downtime path for configuration, subscription, and rule-set
  updates.
- Teardown performs zero subprocess spawns, zero `setns` thread spawns, and zero dead
  `/proc/sys` or route-table writes.
- Verified by unit tests (zero-timeout drain, `ifindex`/`link_mac`/`delete_device_if_exists`,
  `iif daer0peer` batch script falsifiers) and the full KVM VM E2E suite (63 kernel datapath
  cases + 15 privileged ingress/live-CLI/reload/UDP-feedback/DHCP cases).
