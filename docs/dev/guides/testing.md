# Test Architecture

This is the project's test strategy: what each layer is for, where a test belongs, how it is
run, and which gate makes it non-optional. It is the project-specific companion to the neutral
[ADR-0007](../../adr/0007-verification.md) rule that a test which cannot fail is a liability, and
it is recorded as [ADR-0052](../../adr/0052-layered-test-architecture.md).

The short version: **nextest selects the layer, the root harness owns external tests, the
crate owns its unit tests, and every skip has an owner.**

---

## 1. The pyramid

```text
                         ┌──────────────────────────────┐
  L3  E2E                │ real daemon, kernel, nftables│  privileged, serial
                         │ real redirect, real signal   │
                         ├──────────────────────────────┤
  L2  Integration        │ real components over loopback│  unprivileged, parallel
                         │ real router, relay, sockets  │
                         ├──────────────────────────────┤
  L1  Unit               │ one function or type, no I/O │  fast, exhaustive
                         │ parsers, state machines      │
                         └──────────────────────────────┘
```

| Layer | Question it answers | Lives in | Command | CI gate |
| :--- | :--- | :--- | :--- | :--- |
| **L1 unit** | Does this function obey its contract, including its error paths? | `crates/*/src/**` | `cargo nextest run --workspace -E 'kind(lib) + kind(bin)'` | `test` job |
| **L1 doc** | Do the examples an operator copies actually compile? | rustdoc fences | `cargo test --workspace --doc` | `test` job |
| **L2 integration** | Do the real components compose across their seam, and does the built eBPF object satisfy the ABI? | `tests/integration/` | `cargo nextest run --workspace -E 'binary(integration)'` | `integration` job |
| **L3 E2E** | Does a real process, a real redirect, and the real kernel produce the client-visible result? | `tests/e2e/` | `cargo xtask e2e` / `cargo nextest run --workspace -E 'binary(e2e)'` | `e2e` job |
| **L4 artifact** | Does the thing a user downloads install and start? | `cargo xtask dist` output | `cargo xtask dist --out dist` | `package` job, and `release` on a tag |
| **Soak / delivery** | Does it survive sustained traffic and a real node? | `scripts/delivery-check.sh` + site config | `sudo scripts/delivery-check.sh` | release gate, not per-PR |

nextest has no doctest support. `cargo test --workspace --doc` is the one native Cargo command
in the test flow, and it exists because nextest cannot replace it.

The artifact layer is newer than the pyramid and exists because of INC-0002: `packaging/`
and the object compile were only exercised by the release workflow, on a tag, so a packager
that could not run remained undetected until the release. The `package` job now produces the
binary and datapath source archives on every push, unpacks them, runs `daer check` against the installed
configuration and object, and diffs two consecutive runs to prove the archives are
byte-for-byte reproducible. It is not a test of the product's behaviour; it is a test of the
thing an operator actually downloads.

---

## 2. Unit tests live with the code

### Small and medium modules

Inline, at the bottom of the module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    // ...
}
```

The rule is not "small file"; it is **the test is about this module's private contract**. If
it needs a socket, a spawned process, or another crate's public setup, it is not a unit test.

### Large modules: sibling `tests.rs`

When a module's test module is larger than the production code and the growth is test volume
rather than a genuinely large domain, move the whole `mod tests` body to a sibling file:

```text
crates/daer-relay/src/server.rs
crates/daer-relay/src/server/tests.rs
```

and leave only:

```rust
#[cfg(test)]
mod tests;
```

The test file keeps `use super::*;`, so the move is mechanical. Do this when the test module is
roughly 500+ lines or dominates the file, not pre-emptively: a 200-line test module beside 300
lines of state machine is proportionate.

### `test-support`

`crates/test-support` is the shared infrastructure crate. It is a **dev-dependency** and
must never enter a production dependency closure; `tests/integration/test_architecture.rs`
fails if any crate declares it as a normal dependency.

It provides:

- `Scratch` — a unique, self-removing scratch directory. Use it instead of hand-rolled
  `TempDir` structs; the counter and timestamp prevent two tests in one process from deleting
  each other's directory.
- `Scratch::write_private` — writes a config fixture with mode `0600`.
- `nonce()` — a per-run value a hard-coded fixture cannot satisfy.
- `binary()`, `daer()`, `daer_drb()` — locate built binaries from the running test binary, for
  the root harness where `CARGO_BIN_EXE_*` is not defined.
- `workspace_root()`, `workspace_path()`, `read_workspace()`.
- `wait_until()`, `unused_port()`.

A fixture that needs a protocol or a runtime belongs in the test that owns it, not in
`test-support`.

---

## 3. External tests live in the root harness

The workspace root is also the `daer-tests` package. It has an empty library and exactly two
external test targets:

```text
tests/
  common/                 # shared fixtures, included by both entries
    mod.rs
    shadowsocks_server.rs
    shadowsocks_2022_server.rs
  integration/
    main.rs               # target `integration`
    cli_route.rs
    control_router.rs
    dns_end_to_end.rs
    ...
  e2e/
    main.rs               # target `e2e`
    control_transparent.rs
    control_transparent_udp4.rs
    control_transparent_udp6.rs
    protocols_reality_interop.rs
    ...
  fixtures/               # TLS material and reference configs
```

Why one entry per layer:

- **Two link steps instead of one per crate.** The previous layout linked the entire dependency
  graph once per `crates/*/tests/*.rs` file; the root harness has one `integration` binary and
  one `e2e` binary.
- **A real `common` module.** `TempDir`, nonce, process and binary helpers are defined once.
- **A visible layer boundary.** The test name in nextest output starts with
  `daer-tests::integration` or `daer-tests::e2e`, so a failure names the layer.
- **No crate-local `tests/` directory.** `test_architecture.rs` fails if one reappears; an
  external test that needs a crate-private interface is a sign the unit test belongs in the
  crate instead.

`tests/common` is included with `#[path = "../common/mod.rs"] mod common;` in both entries.
Helpers used only by one layer stay in that layer's directory.

---

## 4. Writing a test that can fail

Every test that claims a data path or a contract must name its **falsifier**:

1. **A value only the real path can produce.** A per-run nonce, not `hello`.
2. **A liveness assertion that proves the component was involved.** `Daemon::stats()` advanced,
   a generation was published, a counter moved.
3. **A negative control.** The same input with the mechanism removed must fail; if the control
   passes, the fixture is broken and the test reports that, not a green tick.

A test that starts a fixture and then asks the fixture for its own answer is not evidence. This
is the failure mode [ADR-0007](../../adr/0007-verification.md) records: the old transparent test
started an origin that answered `hello` and asserted `hello`, so it passed with no daemon and no
redirect rule.

### Determinism

- Do not depend on wall-clock duration except through generous timeouts that only fail a hung
  test.
- Do not use a fixed port. Bind port 0 and read the assigned port; `unused_port()` is only for
  an external process that must be configured before it starts.
- Make every scratch directory unique across tests in one process. Use `Scratch`.
- A concurrency test must assert the difference, not only the success:
  `cli_runtime.rs` asserts a spawned task starves on a current-thread runtime **and** runs on a
  multi-threaded one.
- E2E tests are serialised by the nextest `e2e-serial` test group. Do not rely on that for
  correctness; it prevents fixture collisions, not product races.

---

## 5. Ignored tests and privileged gates

An `#[ignore]` attribute is a debt with an owner. It must name the capability or fixture it
needs in the attribute itself:

```rust
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN; run the e2e binary as root"]
#[test]
fn the_object_loads_and_verifies() { /* ... */ }
```

A bare `#[ignore]` fails `test_architecture::every_ignored_test_names_its_prerequisite`.

There is no project-specific shell runner script. Locally, `cargo xtask e2e [kernel|ingress|all]`
builds the binaries as your normal user and runs only the compiled `e2e` binary via `sudo` with
the exact same filters and `skipped: ` failure gate that `.github/workflows/ci.yml` uses. The
`ingress` gate runs inside an isolated `unshare --net --mount` sandbox (with private `/run/netns`
and `/run/daer` tmpfs mounts, a namespace-local `sysfs`, and `cgroup2` at `/sys/fs/cgroup`), so
active host firewalls (e.g. `nftables` `input` drop policies) and a running `daer.service` do not
interfere with or get mutated by the tests:

```sh
cargo xtask e2e kernel   # verifier, TCX, cgroup v2 pname hooks, and in-kernel datapath cases
cargo xtask e2e ingress  # transparent TCP/UDP4/UDP6, private ingress lifecycle, DHCP, cli_live, SIGHUP
cargo xtask e2e          # both gates in order
```

With KVM access, `cargo xtask e2e vm` runs both gates in an offline guest.
See [the guest requirements](cross-repository-debugging.md#offline-privileged-gates).

The underlying raw commands (the exact equivalent of the privileged CI jobs) are:

```sh
cargo build -p daer-cli --bin daer
cargo test -p daer-tests --test e2e --no-run
binary="$(find target/debug -type f -name 'e2e-*' -perm -u+x \
  -printf '%T@ %p\n' | sort -nr | head -n 1 | cut -d' ' -f2-)"

# Kernel datapath: verifier, TCX, cgroup hooks and in-kernel cases.
sudo "$binary" --include-ignored --nocapture --test-threads=1 \
  ebpf_kernel::the_object_loads_and_verifies \
  ebpf_kernel::a_tcx_program_attaches_to_loopback \
  ebpf_kernel::cgroup_hooks_attach_to_the_unified_hierarchy \
  ebpf_datapath::every_datapath_case_passes

# Userspace data path, namespaces and a real SIGHUP.
DAER_NETNS_TEST=1 sudo --preserve-env=DAER_NETNS_TEST "$binary" \
  --nocapture --test-threads=1 \
  control_transparent:: control_transparent_udp4:: control_transparent_udp6:: \
  control_netns_lifecycle:: cli_reload::
```

---

## 6. Running the layers

```bash
# L1: unit tests in lib and bin targets
cargo nextest run --workspace -E 'kind(lib) + kind(bin)'

# L1: doctests (nextest does not run these)
cargo test --workspace --doc

# L2: the root `integration` binary
cargo build -p daer-cli -p daer-drb --bins
cargo nextest run --workspace -E 'binary(integration)'

# L3: the root `e2e` binary (most tests skip without privilege)
cargo nextest run --workspace -E 'binary(e2e)'

# One test while iterating
cargo nextest run -p daer-tests -E 'test(control_router::a_rule_sends_a_flow_direct)'
```

Use `cargo nextest list --workspace` to see the live test inventory. Do not copy counts into
prose; the tree is the source of truth.

The CLI tests need `target/debug/daer` and `target/debug/daer-drb`; build them first. The
integration CI job does this explicitly.

### Privileged gates

There is no runner script. Build the same binary and select the modules shown in section 5;
the commands there are the precise local equivalents of the CI jobs. Host preparation is
[Test Environment Requirements](test-environment.md); the manual kernel procedure is
[Testing the kernel datapath](kernel-test-plan.md).

---

## 7. CI mapping

[CI](../../../.github/workflows/ci.yml) runs on pull requests, pushes to main and
manual dispatch. [Release](../../../.github/workflows/release.yml) calls CI on
the candidate commit. CI calls [Security](../../../.github/workflows/security.yml)
once per run, so both paths enforce the same dependency policy.
Security also runs independently on Mondays at 03:17 UTC and on manual dispatch.
Reproduce the policy check with `cargo deny --locked --all-features check`.
The workflow installs the checksummed cargo-deny binary directly.

External actions use full commit IDs. [Dependabot](../../../.github/dependabot.yml)
groups action updates weekly. Review tool versions and checksums in shell steps
separately when upgrading the fixtures.

| Job | Layer | What it proves |
| :--- | :--- | :--- |
| `lint` | Automation | actionlint checks workflows and embedded shell, ShellCheck checks tracked shell scripts, `py_compile` and fixture controls check tracked Python scripts |
| `supply-chain` | Dependencies | cargo-deny checks advisories, licenses, bans and sources |
| `test` | L1 + doc | netune provenance, rustfmt, ABI/events/incident checks, strict Clippy, unit tests, harness self-checks, and doctests pass |
| `integration` | L2 + ABI | real components compose over loopback, the compiled eBPF object satisfies ABI/CO-RE/BTF checks with zero skips, unprivileged preflight passes, and the test architecture audit runs here |
| `e2e` | L3 | builds once via `cargo xtask e2e all` (verifier, TCX, cgroup hooks, in-kernel datapath cases, transparent TCP/UDP4/UDP6, feedback, netns lifecycle, DHCP, live CLI, `SIGHUP`), Xray and Hysteria 2 protocol interop, and isolated REALITY delivery/readiness/crash recovery |
| `package` | L4 | installed binaries and configuration work, `build-object.sh` parses cleanly, and repeat packaging produces identical archives |

A green `test` job alone is not a delivery claim. The release gate remains
[Production Readiness](../production-readiness.md).

### Protocol reference servers

The protocol gate selects every non-ignored test whose module starts with
`protocols_`. Add new protocol modules to [the E2E harness](../../../tests/e2e/main.rs)
with that prefix. Reserve explicit ignores for cases that require a separate lab,
network or site credentials. Install Xray and Hysteria on `PATH` or set
`XRAY_BIN` and `HYSTERIA_BIN`. The fixtures also use OpenSSL and iproute2.
CI verifies the reference binary digests and fails on any runtime `skipped: ` marker.

```bash
cargo nextest run -p daer-tests --locked --profile ci --no-capture --no-tests fail \
  -E 'binary(e2e) & test(/^protocols_/)'
```

### Release checks

Manual dispatch builds and tests both architectures without publishing. Only a
push of the matching version tag can publish. Before tagging, put the candidate
first in the [changelog](../../../CHANGELOG.md) and update the
[baseline digests](../../../tests/fixtures/previous-release.sha256) from the
previous stable release. Check both architecture archives against its published
SHA256SUMS. The workflow checks the filenames against the changelog and verifies
the downloaded bytes before installing them on disposable VMs.

The x86_64 build runs `bash tests/fixtures/drb-budget.sh`. The
[fixture](../../../tests/fixtures/drb-budget.sh) verifies a pinned geosite snapshot,
extracts the CN rules and compiles them with the candidate daer-drb. When updating
the dataset, review the domain count, positive and negative probes and budgets in
[the integration suite](../../../tests/integration/routing_artifact_budget.rs).
A missing corpus, empty test selection, incorrect match, oversized archive or
exceeded timing budget fails the job. Timing uses the median of five samples.
These limits detect large regressions. Measure sustained throughput and tail
latency on a dedicated target under representative traffic.

The tag job verifies the combined checksums and attests the archives and
SHA256SUMS before publication. To verify a downloaded file, run
`gh attestation verify FILE --repo daer-net/daer` with the file path in place
of `FILE`.

## 8. Known gaps

These are test gaps, not documentation caveats. A change that closes one should add the
falsifier, not just the assertion.

| Gap | Why it matters | Next step |
| :--- | :--- | :--- |
| Coverage measurement | Layer counts show activity, not which lines are unreached | Add a non-gating `cargo llvm-cov` report; gate only after a baseline is recorded |
| Mutation testing | A green suite does not prove the assertions are sensitive | Run `cargo-mutants` over `daer-routing` and `daer-sniff` on a schedule |
| Soak / capacity | A flow passing once is not sustained load | 24-hour run with fd/map/session leak checks (production readiness) |
| Cross-crate fixture crate | `tests/common` is compiled into both entries, which is the intended cost | Revisit only if a third test binary appears |

The omissions are deliberate: a suite that claims complete coverage while these are open would
be the softened claim ADR-0007 exists to prevent.

---

## 9. Adding a test

1. Decide the layer with the table in §1. If the property needs a socket or a process, it is not
   a unit test.
2. Put a unit test in the crate. If it is about a large module and bloats the file, use
   `src/<module>/tests.rs`. If it needs shared infrastructure, use `test-support`.
3. Put an external test in `tests/integration/` or `tests/e2e/`, add its `mod` line to the
   corresponding `main.rs`, and state its falsifier in the module doc.
4. Run the narrow nextest filter first, then the layer.
5. Run `cargo nextest run --workspace -E 'binary(integration)'`; the architecture test checks the
   new ignore reason and harness location. If the test needs privilege, add its module or exact
   name to the matching CI job's `e2e` command.
6. If the test changes a system invariant, update `docs/dev/standards/registry.md` and the ADR that
   owns it.

## QUIC fallback experiment

[ADR-0059](../../adr/0059-datagram-admission.md) records the measurements. This optional
browser experiment isolates client behavior from the privileged ingress tests.
It uses Chrome, OpenSSL, Python 3.11 or later and aioquic. Run it as an ordinary
user on a machine with IPv4 and IPv6 loopback.

```sh
lab="$(mktemp -d)"
python3 -m venv "$lab/venv"
"$lab/venv/bin/python" -m pip install aioquic==1.10.0
for host in 127.0.0.1 ::1; do
    timeout 180 "$lab/venv/bin/python" tests/fixtures/quic_fallback.py --host "$host" --rounds 10
done
```

Use `--browser PATH` for a different Chrome executable. For Flatpak Chrome, add
`--profile-parent "$HOME/.var/app/com.google.Chrome/cache"` so the browser and
harness can access the same temporary profiles. The fixture creates a temporary
certificate, pins its public key for the child browser and removes each profile
and netlog when the trial ends.

Each round shuffles three cases. A page over TLS closes its TCP connection before
the browser requests a subresource. The baseline omits Alt-Svc. The other cases
advertise HTTP/3 on the same ephemeral port. A bound UDP socket stays silent in
one case and the kernel reports a closed UDP port in the other. For the warm
condition, Chrome first fetches a script over HTTP/3 from another loopback port.
Only that origin is forced to use QUIC.

The fixture checks the warm-up protocol, verifies UDP arrival at the silent sink,
checks for a Chrome UDP refusal in the closed-port case and rejects unexpected
UDP traffic at the baseline origin. It reports the measured resource's
`responseStart - startTime` in milliseconds. Compare distributions within the
same browser version. A difference in latency is an observation, never a CI
pass condition.

## UDP rejection through the real redirect

The `e2e` job and `cargo xtask e2e ingress` run [the isolated fixture](../../../tests/fixtures/udp_feedback.sh).
After building the daemon, object and E2E binary, pass the executable printed by
`cargo test --test e2e --no-run` as the sole argument to
`sudo sh tests/fixtures/udp_feedback.sh`. Use a disposable Linux runner with
TCX, cgroup v2, iproute2 and util-linux. The fixture unshares network, mount
and PID namespaces and times out after 90 seconds. It runs the same socket
test locally and from a LAN namespace with the feature disabled and enabled.

The negative controls include an unrelated connected socket, a repeated
datagram, a blocked destination and a short datagram. The fixture checks
status after the five-second sampling interval and requires clean shutdown.
A missing redirect cannot pass the active arm. The silent arm also requires
the daemon's policy counters to account for the packets.

For the optional browser experiment, use the same configuration in a disposable
VM. Move the `other` veth into a separate origin namespace with the fixture's
gateway MAC and addresses `192.0.2.2/24` and `2001:db8:1::2/64`. Set its default
routes via the WAN addresses of the daemon host. Enable loopback in the origin
and client namespaces. Run the Python fixture in the origin namespace with
permission to bind port 443. Supply a `--browser` wrapper that enters the
host or LAN network namespace before launching the browser. Share the profile
directory across those namespaces. Run each address with the daemon flag
absent for `drop` and present for `reject`.

```sh
timeout 90 python3 tests/fixtures/quic_fallback.py --host 192.0.2.2 --redirect reject --rounds 5 --browser /path/to/wrapper
```

The origin keeps UDP/443 bound for both arms. Any UDP delivery there fails
the experiment. Check one protocol denial per trial in the daemon debug log
to rule out a browser that skipped UDP. NetLog must show a UDP refusal only
in the active arm. [ADR-0060](../../adr/0060-udp-rejection-feedback.md) records the results.

## Automated service acceptance

The readiness fixture also runs a client as UID 65534. The delegated group can
query the admin socket. Dropping the group must prevent that query, and even
a group member must be denied the full status socket.

Build the daemon and object, then run the [disposable lab](../../../tests/fixtures/delivery.sh)
on a dedicated Linux runner with BTF, TCX, cgroup v2, Xray, Python 3.10+, iproute2,
bpftool, curl, util-linux, coreutils and nftables. The fixture creates private mount,
network and PID namespaces. Kernel BPF and cgroup operations still require host
privileges. The CI kernel job supplies the reference Xray version.

```bash
cargo build --locked -p daer-cli --bin daer
cargo xtask ebpf
PYTHONPATH=scripts python3 tests/fixtures/acceptance_test.py
sudo sh tests/fixtures/delivery.sh
```

The lab generates an ephemeral UUID and key pair and runs Xray, a TLS target and
HTTP origins on the far side of a veth. It needs no subscription or external node.
Both ports return 200. Only the measured socket must match a proxy decision,
selected lab node and clean bidirectional completion. A further 300 requests
exercise recovery before the SIGKILL and topology comparison. The DNS matrix
also checks three port conflicts and one successful start.

The [release workflow](../../../.github/workflows/release.yml) requires CI before
packaging. A fresh hosted VM per architecture runs the [lifecycle fixture](../../../tests/fixtures/lifecycle.sh)
with a baseline and candidate archive. It writes system directories and requires
a disposable VM. The candidate comes from the verified build job. For offline
installation use `scripts/install.sh --archive FILE SHA256` with the expected digest
obtained independently from the trusted release. A checksum alone does not establish
the publisher's identity.

### Load and soak

The [lab](../../../tests/fixtures/delivery.sh) accepts `--sample` for one minute
or `--soak` for 24 hours after the burst. Each adds one local Vision exchange
per second and a quiet drain. CI runs the burst on pull requests and the minute
sample on `main`, releases, and manual dispatch. The long synthetic
run checks repeatability on a dedicated machine. Its workload cannot qualify a
site with a different traffic mix.

For the site gate, warm the daemon, stop requests and allow sessions to expire.
Run the [observer](../../../scripts/soak.py) on the disposable target with a
separate representative traffic generator. Begin traffic after the baseline
appears, and stop at the drain message. Replace the example RSS, file descriptor
and retained growth limits with budgets set before testing.

```bash
sudo timeout -k 10 87000 python3 scripts/soak.py --rss-mib 512 --fd-limit 8192 --growth-mib 64
```

The observer requires live socket snapshots, traffic every minute, stable run
and map identities, unchanged error counters and recovery to baseline FDs
with no live flows after drain. It reports shorter runs separately. Record
map occupancy, client errors, latency percentiles and achieved throughput
alongside the output. A map ID identifies the map, not its occupancy.

Current process ceilings are 4,096 supervised TCP flows, 1,024 default UDP
peers, 256 pending datagram sends or local replies combined, and 256 workers
per explicit DNS transport. TCP DNS frame reads and writes have 30-second
deadlines. The [readiness fixture](../../../tests/fixtures/readiness.py) disables
state-file publication, fills DNS TCP slots, checks UDP service and a queued TCP
query, then checks recovery, the saturation event and a client bundle. The
[burst fixture](../../../tests/fixtures/delivery_lab.py) reports completed requests
per second and nearest-rank p50, p95 and p99 request times. It checks that TCP
flows, UDP sessions and UDP and DNS worker sets drain. See the
[status fields](../../how-to/diagnostics.md) for interpretation.

The private JSON event log retains
a current and a previous file of at most 16 MiB each.
