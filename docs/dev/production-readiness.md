# Production Readiness

This page is the release gate for putting `daer` in front of real traffic. It is not a
feature list. A build that passes unit tests is not automatically a production build.

> **Decision on 2026-12-24 — hold general deployment.** Use the current
> 0.1.9 working tree for isolated staging. The assessment covers uncommitted
> changes based on `e87cddf`. Recheck the final release commit on its target host.

## Evidence for this candidate

The workspace still reports `0.1.9`. The existing `v0.1.9` tag points to an
earlier commit. Use a new version and matching changelog section before tagging
this work. The x86_64 checks use a disposable Debian 6.12.117 guest with BTF.
The Clang 15 and second-kernel observations below predate the latest
changes and need fresh runs for their respective targets.

| Area | Result | Scope |
| --- | --- | --- |
| Workspace | Pass | 1,148 nextest passes, 17 skipped. Rustdoc ran one example and ignored one illustrative snippet. Format, strict Clippy, workspace binaries, doctests, ABI, events, incident records and object preflight passed. Privileged coverage is recorded separately. |
| Reference servers | Pass on x86_64 | 21 tests across five suites with Xray 26.10.21 and Hysteria 2.14.1. The fragmented UDP test also passed 20 consecutive runs with two simultaneous sessions and reverse-order reads. |
| Local administration | Pass in isolation | A non-root group member queried the admin socket. Removing group membership denied access. The delegated client could not open the full status socket. |
| x86_64 release | Pass | Locked optimized build. Two packaging runs from the same inputs gave identical SHA-256 sums for the binary and source archives. Extracted binaries ran, the bundled configuration and object passed `check`, and the delivery script's preflight passed with that configuration. |
| eBPF build | Pass after correction | Clang 15 rejected the result of the atomic addition with its default BPF target. The workspace and packaged rebuild script now select ISA v3. Clang 15 and 22 compiled production and test objects and rebuilt the packaged source against host BTF. The Clang 22 objects remained byte-identical to the ones tested in the guests. |
| Kernel | Pass with BTF on x86_64 and emulated ARM64 | Debian 6.12.117 x86_64 with BTF passed all 60 datapath cases, TCX attach, cgroup process-name lookup and object checks (20 maps, 20 programs). A 6.18.44 guest without kernel BTF failed the test-program verifier and process-name checks with both the baseline and candidate objects. |
| UDP feedback | Pass in both x86_64 guests | [ADR-0060](../adr/0060-udp-rejection-feedback.md) and the [isolated fixture](testing.md#udp-rejection-through-the-real-redirect) cover local and LAN IPv4 and IPv6 clients. The packaged unit omits `--udp-reject` and `CAP_NET_RAW`. The disabled arm submitted zero responses. Enabling feedback remains an operator decision. |
| Dependency policy | Pass | Locked serde, serde_core and serde_derive at 1.0.230. Cargo deny passed advisories, bans, licenses and sources. Warnings remain for duplicate versions, wildcard requirements and unused license allowances. |
| Readiness and lifecycle | Pass in isolation | With either or both DNS ports occupied the process exits before readiness. With both ports free, 256 stalled TCP clients filled the DNS worker set. UDP still answered, the queued TCP query completed after release, and the live socket supplied a bundle despite a failed state-file write. Required relay failure and normal shutdown have separate tests. See [ADR-0061](../adr/0061-service-readiness-and-capacity.md). |
| Privileged ingress | Pass on x86_64 | Debian Linux 6.12.117 guest. 15 passed with no runtime skips. The two ignored entries are the invalid single-namespace topology and a child test invoked by the dual-stack driver. Includes DHCP, reload, status, transparent TCP and UDP and private ingress teardown. Sending SIGHUP immediately on `daemon.listening` exposed a startup race. After moving signal registration earlier, eight additional repetitions reached readiness and published generation two. |
| ARM64 | Partial | Cross-built debug binaries in QEMU system emulation with Debian Linux 6.12.117. Both binaries ran, the packaged sample configuration passed with the object, and all five kernel tests passed including 60 datapath cases, TCX and cgroup hooks. Native packaging, lifecycle and performance still require native execution. |
| REALITY delivery | Pass in the isolated lab | Generated Xray credentials, a real Vision tunnel and direct HTTP 200 control. Correlated by socket endpoints, decision, node and clean bidirectional completion. SIGKILL restored the TCX identities, qdisc configuration, interface and namespace state. A subsequent direct request succeeded. |
| Resource admission | Pass in isolation | TCP supervision and blocked datagram tests cover shedding and recovery. DNS TCP saturation, UDP isolation, queued query recovery and snapshot fallback failure were exercised in the guest. |
| Sustained capacity | Partial | The local burst and one-minute sample below establish short-run recovery. Target workload and map occupancy remain open. |
| Upgrade and rollback | Pass in x86_64 systemd guest | From the v0.1.8 source tag to the candidate package. Runtime state and event files were mode 0600. Reload changed generation, two restarts and stop/start succeeded. A corrupt backup was rejected before replacing the binary. An intact restore matched both binaries, unit, BPF object and configuration, then started successfully. |

### Diagnostic load sample

The packaged x86_64 daemon completed 300 local Vision requests at concurrency
six in a four-vCPU guest. The burst averaged 662.3 requests/s. Latency was
7.90 ms at p50, 13.97 ms at p95 and 35.52 ms at p99. After one more minute
of traffic and 15 seconds of drain, RSS was 19,660 KiB and the daemon held
59 FDs. TCP flows, UDP sessions and DNS and UDP workers returned to zero.
Map IDs remained stable and the observed failure counters stayed at zero.
The endpoints were local to the guest. Measure latency, throughput and map
occupancy on site before using these results for capacity planning.

## Remaining site evidence

The [automated lab](testing.md#automated-service-acceptance) needs no external
account. It runs on a private network and exercises both success and failure.
The release workflow includes the CI and lifecycle gates, but a local run cannot
attest the hosted jobs. Keep production approval pending until the final commit
passes the checklist below on the intended platform, including measured node
delivery and 24 hours of representative traffic.

## 1. What "production ready" means

A production candidate must pass every gate in this section on the target kernel and hardware,
not only on a developer machine.

| Gate | Command | What it proves |
| :--- | :--- | :--- |
| Build and unit contract | [Build and verification commands](build-and-run.md#4-verifying) plus `cargo nextest run --workspace` and `cargo test --workspace --doc` | Unit, integration and documentation tests, architecture checks, ABI, events, incident records and object preflight |
| Kernel datapath | `cargo xtask e2e kernel` (see [Testing §5](testing.md#5-ignored-tests-and-privileged-gates)) | verifier acceptance, TCX and cgroup v2 hook attachment, in-kernel datapath cases |
| Userspace data path | `cargo xtask e2e ingress` (see [Testing §5](testing.md#5-ignored-tests-and-privileged-gates)) | transparent relay, IPv4/IPv6 UDP, private ingress lifecycle, DHCP, `cli_live`, `SIGHUP` reload |
| Real delivery | `sudo scripts/delivery-check.sh --config <site.toml>` | real daemon, real TCX, real node, `example.com` returns 200 |
| Termination | the same delivery check | `SIGKILL` leaves no TCX link, qdisc, veth, namespace or `daer0` sysctl |
| Install and lifecycle | `scripts/install.sh`, then repeated `systemctl restart daer` and one `stop`/`start` | the packaged unit starts, reloads, drains, and survives repeated restarts and a stop/start without stale state |
| Soak | at least 24 h of representative traffic | no fd/map/session leak and no unbounded memory growth |

The layers, their placement rules, and the reason a skip is not coverage are defined in
[Test Architecture](testing.md) (ADR-0052).

The site configuration used by the delivery check is **not** in the repository. It belongs under
the ignored `target/` directory or outside the tree, and must be readable only by the operator.

## 2. Mandatory production checklist

Check these items for the release commit and intended host. Guest results above
remain useful evidence when a target-specific item is open.

- [ ] `cargo nextest run --workspace` and the non-test checks pass on the release commit.
- [ ] The privileged kernel `e2e` cases pass on the target Linux 6.6+ kernel and print no
      `skipped: ` line.
- [ ] The privileged ingress `e2e` cases pass and print no `skipped: ` line.
- [ ] The measured request returns HTTP 200 through its intended node and the direct-path negative control fails the proxy check.
- [ ] The same run prints the `SIGKILL` line proving no daer-owned network state survives.
- [ ] TCP, UDP (if required), IPv4 and IPv6 match the intended deployment.
- [ ] The host has been prepared according to [Test Environment Requirements](test-environment.md),
      including a cgroup v2 unified hierarchy for `pname`.
- [ ] No host firewall rule depends on a site-configured socket mark; the mark is internal
      (`0x64616572`) and the datapath compares it itself.
- [ ] A systemd install/upgrade/rollback path has been exercised on a disposable host.
- [ ] A 24-hour soak has completed with no leaked sessions, fds or maps.
- [ ] `daer status --json` returns a snapshot while traffic is being proxied.
- [ ] A failed daemon start leaves no `daer0`, `daer0ns`, TCX link or stale sysctl behind.
- [ ] `state.json`, `events.jsonl`, incident bundles and `persist.d` are `0600`/`0700`,
      not world-readable; the unit carries `UMask=0077`.

## 3. Known gaps

These are not documentation caveats; they are reasons a production rollout can fail.

- **UDP tproxy must be green on the target host.** IPv4 and IPv6 now each have a
  two-namespace fixture ([IPv4](../../tests/e2e/control_transparent_udp4.rs) and
  [IPv6](../../tests/e2e/control_transparent_udp6.rs)). A local workspace skip is not coverage; the target gate must run both.
- **The TCX delivery gate is the final proof.** A successful TCX attach is not delivery; the
  real daemon must move a real flow through the listener and return a response.
- **The `pname` cgroup hooks must attach on the target host.** The loader attaches all six
  cgroup v2 hooks at startup; if the kernel has no unified hierarchy or the attach is denied,
  the daemon refuses to start. The privileged kernel gate now includes that attach, but the
  real target-host result is still required.
- **The eBPF object no longer carries unattached classifier variants.** The inherited
  TCP-offload path and the combined-role classifiers were removed; the supported topology is
  one role per interface, and overlap is rejected. The object now consists of the attached
  TCX classifiers, the attached cgroup v2 hooks, and the maps/telemetry they use.
- **Coexistence with other eBPF programs is not a tested production mode.** TCX chain order,
  socket assignment and cgroup rewrites can preempt or bypass daer. Use a clean test host
  unless the interaction has been deliberately designed and verified.
- **Site capacity remains unmeasured.** The lab burst and minute sample do not
  establish a throughput limit. Track RSS, FDs, map identity, overflow and live
  sessions through load and drain. Inspect target map occupancy separately.
  Stable map IDs cannot establish that an individual map releases its entries.

## 4. Release rule

A `0.x` tag is a release of the code, not a production certification. Do not describe a tag
as production-ready until the delivery check has passed on the target kernel and its output
has been attached to the release review. A green `cargo nextest run --workspace` alone is not
enough: it runs deterministic tests, not the real TCX delivery path.

For host preparation, including removal of an old `dae` installation or another proxy, see
[Test Environment Requirements](test-environment.md).
