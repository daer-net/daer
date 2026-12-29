# Cross-repository verification

Start with [verified worktrees](local-worktree.md). Record the exact binary,
object and dependency sources for both runs. Use the same rule provider files.
Keep the following forms of evidence separate.

| Experiment | What it establishes | What can invalidate it |
| --- | --- | --- |
| Local reference proxy and loopback origin | Protocol interoperability for a controlled peer | Missing reference binary, no negative control or no payload check |
| Offline guest | Kernel verifier, TCX, cgroups, transparent TCP and UDP, daemon lifecycle | Empty filters, runtime skips or missing guest completion |
| Live election | The selected stream and optional UDP DNS request work along the observed route | An unmarked probe crossing a local proxy or a changed subscription |
| Clean-host delivery | A deployed binary, object, rules and real network work together | Existing ingress state, stale binaries or a different upstream |

## Offline privileged gates

On Linux x86-64, provide a trusted bootable kernel and the corresponding installed
module directory named after its kernel release. The host needs access to
`/dev/kvm`, QEMU x86-64, GNU cpio, ldd, static BusyBox with udhcpc, iproute2,
nftables, dnsmasq, kmod, sysctl, timeout, mount, umount, unshare and nsenter.
Allow space under `target/` for the temporary root and uncompressed archive.

```sh
export DAER_VM_KERNEL=/path/to/vmlinuz
export DAER_VM_MODULES=/path/to/lib/modules/6.x.y-release
cargo xtask e2e vm
```

The guest has no network adapter, host disk, shared directory or personal config.
The initramfs contains the binaries built by xtask, their libraries, test objects,
guest utilities and kernel modules. The VM reuses the [existing gates](testing.md#5-ignored-tests-and-privileged-gates).
QEMU is terminated after 240 seconds. An incomplete boot or a runtime skip fails
the run. The feedback client runs separately inside its parent fixture. The
obsolete single-namespace UDP test stays ignored in favor of the veth fixtures.

## Live probes

Run the following from each checkout with a private configuration. Compare
`--list` first. Probe reports may contain node names and endpoints.

```sh
target/debug/daer check --host -c daer.site.toml
target/debug/daer probe election proxy --list --json -c daer.site.toml
target/debug/daer probe election proxy --json -c daer.site.toml
target/debug/daer probe election quic --json -c daer.site.toml
```

Batch JSON reports the requested `socket_mark`, `local_interception_possible`
and `udp_dns_required`. A missing mark with a running daemon leaves attribution
open: even with [ADR-0065](../../adr/0065-sniff-dial-authority.md) preventing
uncorroborated SNI destination hijacking, an unmarked probe still traverses the
daemon's routing and proxy stack (and older installed daemons still rewrite
sniffed destinations). A mark alone cannot attest to an independent path. Repeat
on a clean host with independent egress and compare an independent client. A VM
using host user-mode networking can share interception on the host.

Use a known-good proxy and a negative control. Compare the first failing phase
and the precise transport settings. Check server name, URL path, Host, clock,
credentials and provider status before changing protocol code. Keep provider
secrets out of reports. For an untrusted certificate obtain a verified identity
or corrected chain from the provider. Retain certificate validation in controls.

For deployment on a separate machine, follow the
[clean-host procedure](test-environment.md). Use the installed object's explicit
path with `check --host --object` and inspect `status --nodes` after startup.
Offline `route` has no live samples for an automatic URL election.
