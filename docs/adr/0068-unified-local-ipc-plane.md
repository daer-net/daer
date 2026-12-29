---
id: ADR-0068
title: "Unified local Unix-socket IPC control and monitoring plane (daer-ipc)"
status: accepted
date: 2026-12-29
scope: [architecture/ipc, cli/surface, control-plane/observability, security/authorization, docs]
supersedes: []
superseded_by: []
amends: [ADR-0041, ADR-0047]
---

# 0068. Unified local Unix-socket IPC control and monitoring plane (`daer-ipc`)

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0015](0015-cli-is-four-verbs.md), [ADR-0018](0018-userspace-data-path-is-daer-relay.md),
  [ADR-0040](0040-typed-diagnostic-plane.md), [ADR-0041](0041-runtime-status-verb.md),
  [ADR-0046](0046-resource-election-model.md), [ADR-0047](0047-runtime-election-control.md),
  [ADR-0057](0057-manual-group-elections-and-cache-fallback.md)

## Context

ADR-0041 and ADR-0047 established the right security posture — local Unix domain sockets with
kernel-enforced permissions and no in-daemon HTTP/WebSocket server — but evolved in two
independent increments that left a fragmented, CLI-private IPC surface unsuitable for external
monitoring and control frontends (Web panels, desktop clients, TUIs, or telemetry exporters):

1. **Historical misnomer and split wire protocols.** The read-only status socket was named
   `/run/daer/control.sock` and spoke a rigid 9-byte plaintext command (`"snapshot\n"`). The
   writable socket `/run/daer/admin.sock` spoke unframed, unversioned JSON objects with no
   delimiter, relying on EOF/parse-error probing. Neither protocol carried a wire version or a
   `generation` tag across views.
2. **Privilege gap for unprivileged panels.** A delegated non-root panel process in
   `DAER_ADMIN_GROUP` could connect only to `admin.sock` (which exposed only `nodes`, `groups`,
   `elections`, `elect`, and `reset`) and was locked out of `control.sock`, `state.json`, and
   `events.jsonl` (`0600 root:root`). Monitoring therefore forced frontends to run as `root`,
   undermining privilege separation.
3. **Missing monitoring and control primitives.**
   - `Router::nodes()` attached `health` only to the *currently effective* node of each
     election, leaving non-selected candidates unmeasured in views; `elections` returned only a
     candidate count, forcing callers to issue three non-atomic RPCs.
   - Real-time TCP byte counters were absent from the live status snapshot (TCP bytes were
     logged only at flow close), preventing live throughput graphs for long-lived streams.
   - Live active flows, compiled rule summaries with userspace hit counts, asset refresh status
     (subscriptions and rule providers), live routing simulation, and non-blocking metric/event
     streaming were unavailable over IPC.
   - Control was limited to `elect`/`reset`; an operator or panel could not trigger a
     config-scoped active probe, close existing flows on a switched node, or trigger a
     synchronous reload with structured feedback.
4. **No typed external contract.** Wire types and snapshot JSON were assembled ad hoc inside
   `daer-cli`, leaving external Rust or non-Rust clients without a versioned schema or reusable
   protocol crate.

## Decision

Keep the strict refusal of an in-daemon HTTP/WebSocket listener (ADR-0041), and rebuild the
local Unix-socket plane cleanly around one versioned, typed, NDJSON wire contract shared across
two role-scoped sockets.

### 1. A Layer 1 wire-contract crate: `daer-ipc`

Add `crates/daer-ipc` to Layer 1. It depends only on `serde`, `serde_json`, `thiserror`, and
(behind the optional `schema` feature) `schemars`. It depends on no other `daer-*` crate, no
`tracing`, no `tokio`, no `netune`, no `aya`, and no HTTP or Protobuf stack.

`daer-ipc` is the single source of truth for:

- protocol constants (`PROTOCOL_VERSION = 1`, `MAX_REQUEST_BYTES = 16384`, default socket paths);
- NDJSON framing codecs and envelopes (`Request`, `Response`, `StreamFrame`, `ErrorBody`,
  `ErrorCode`);
- the complete method catalog (`Method`, `MethodScope::Read | MethodScope::Write`);
- all typed request parameters, response payloads, views, and `StatusSnapshot`.

Any external Rust client (e.g., a future `daer-web`, `daer-tui`, or desktop companion) may
depend directly on `daer-ipc`; non-Rust clients consume the documented NDJSON v1 protocol and
its JSON Schema.

### 2. Clean break on socket topology and least-privilege delegation

Retire the misnamed `/run/daer/control.sock` cleanly in favor of `/run/daer/status.sock`:

| Socket | Default Mode | Opt-in Delegation | Scope |
| :--- | :--- | :--- | :--- |
| `/run/daer/status.sock` | `0600 root:root` | `DAER_STATUS_GROUP` (`0660 root:<group>`) | **Read-only.** Rejects every `MethodScope::Write` method at dispatch with `permission_denied`. |
| `/run/daer/admin.sock` | `0600 root:root` | `DAER_ADMIN_GROUP` (`0660 root:<group>`) | **Read + Write.** Complete superset of `status.sock`, plus all audited runtime mutations. |

Directory traversal policy for `/run/daer`:

- Neither group configured (or invalid): `0700 root:root`.
- One group configured (or both resolving to the same GID): `0710 root:<gid>` (group search only).
- Two distinct groups configured: `0711 root:root` (search only, never listable; every file
  inside remains `0600 root:root`, except explicitly delegated `0660` sockets).

An unprivileged Web/Client panel runs as a dedicated non-root user in `DAER_ADMIN_GROUP` and
needs only `/run/daer/admin.sock` for both full monitoring and control. A read-only exporter
runs in `DAER_STATUS_GROUP` on `/run/daer/status.sock` and is kernel-prevented from ever opening
the writable socket. `state.json`, `events.jsonl`, and `daer.lock` remain `0600 root:root`.

### 3. Unified Wire Protocol v1 (NDJSON over Unix Stream Socket)

Every message in both directions is one UTF-8 JSON object terminated by `\n` (LF).

- **Request**: `{"v":1,"id":<optional>,"method":"<name>","params":{...}}\n`
- **Unary response**:
  - Success: `{"v":1,"id":<echoed>,"ok":true,"generation":"genN","result":{...}}\n`
  - Error: `{"v":1,"id":<echoed>,"ok":false,"generation":"genN","error":{"code":"...","message":"...","remediation":"..."}}\n`
- **Persistent connection reuse**: Clients may issue one request and disconnect (CLI / `socat`)
  or reuse one connection across multiple unary requests (idle timeout 30 s).
- **Streaming push (`subscribe.*`)**: A client upgrades a connection by sending a `subscribe.*`
  request. The connection acquires a permit from an isolated stream pool (`MAX_STREAM_CLIENTS = 8`
  per socket) and releases its unary RPC slot (`MAX_RPC_CLIENTS = 16` per socket) so long-lived
  frontends can never starve `daer status` or `daer elect`. The daemon sends an initial `ok`
  acknowledgment followed by `{"v":1,"id":...,"event":"...","seq":N,"ts_ms":...,"data":{...}}\n`
  frames. Backpressure is strictly bounded: broadcast channels drop old items for lagging
  subscribers with an explicit `event = "lagged"` frame, and any subscriber whose socket write
  blocks for more than 2 s is disconnected without impacting the data path.
- **Per-method deadlines**: Standard unary methods enforce a 5 s deadline; active network/reload
  methods (`election.probe`, `daemon.reload`) enforce a bounded 30 s deadline with single-flight
  serialization so clients cannot trigger concurrent reload or probe storms.

### 4. Complete, orthogonal method catalog

**Read-only methods (`status.sock` and `admin.sock`):**

- `system.info` — protocol version, daemon version, `run_id`, `pid`, `uptime_secs`, `generation`,
  `socket_scope`, supported methods, and `config_path` (path only, never content).
- `status.snapshot` — live, on-demand typed `StatusSnapshot` (`schema = 1`, additive) assembled
  from live atomics + cached BPF counters, including real-time TCP `to_upstream`/`to_client`
  bytes symmetrical with UDP. Periodic 5 s writes continue only for the crash-fallback
  `/run/daer/state.json`.
- `nodes.list` — full node catalog with protocol, security, UDP capability, subscription,
  detour, owning elections, `elected_by`, and cached health (populated for any probed candidate,
  not only the currently selected node). Optional `subscription` filter.
- `groups.list` — all resource pools (`name`, `candidates`, `elections`).
- `elections.list` — all elections with full ordered per-candidate detail (`node`, `protocol`,
  `udp`, `subscription`, `alive`, `latency_us`, `in_cooldown`, `probed`, `is_default`,
  `is_pinned`, `is_effective`) in one atomic generation view.
- `rules.list` — compiled routing rules (`index`, `name`, `text`, `action`, `kernel_offloaded`,
  `userspace_hits`), `fallback`, and `policy_hash`.
- `assets.status` — metadata for loaded subscriptions and rule providers (counts, source/outcome,
  refresh timestamps, errors; **never raw URLs or credentials**).
- `flows.list` — currently active TCP flows and UDP sessions (`flow_id`, `l4`, `generation`,
  `source`, `destination`, `domain`, `domain_source`, `process`, `rule`, `outbound`, `node`,
  `started_at_ms`, `to_upstream`, `to_client`), with optional `l4`/`election`/`node`/`limit`
  filters.
- `route.explain` — live routing evaluation against the active generation (including live
  election overrides and health) via `Router::explain_flow`.
- `subscribe.metrics` — periodic real-time `MetricsSample` push (`interval_ms` clamped to
  `250..=60000`, default `1000`), including computed TCP/UDP `tx_bps`/`rx_bps`.
- `subscribe.events` — live typed diagnostic event push from a bounded non-blocking broadcast
  tap on the daemon's tracing subscriber (zero work when no subscribers are connected),
  filterable by `min_level`, `codes`, and `flow_id`.

**Read-write methods (`admin.sock` only; audited with `SO_PEERCRED` `uid`/`pid`):**

- `election.set` — pin an existing election to a valid candidate, persist atomically before
  applying, and optionally close active flows using that election (`close_existing`).
- `election.reset` — remove a runtime override atomically and optionally close existing flows.
- `election.probe` — actively probe candidates of a config-declared election (or one named
  candidate) using the election's declared probe settings (or built-in defaults for manual
  elections) with `SO_MARK` (`[INV-MARK-01]`), recording live measurements into the active
  router and returning per-candidate results. Never accepts client-supplied URLs or hosts.
- `flows.close` — close matching active TCP flows and UDP sessions by `flow_id`, `election`,
  `node`, or `all = true` (empty filter rejected). Aborted flows are cleanly distinguished from
  panics so `flows.panicked` and `flow.abnormal_end` are never inflated.
- `daemon.reload` — synchronously re-read the daemon's own configured `--config` path through
  the same serialized single-flight reload pipeline as `SIGHUP` (`scope = "all" | "rule_providers"`),
  returning a structured `ReloadResult` or `reload_rejected` error without touching the running
  generation on failure.

### 5. Transport boundary preservation (`[INV-RELAY-01]`)

`daer-relay` gains only pure transport mechanics:

1. Incremental relaxed-atomic TCP byte counting via `CountedStream` inside `splice`.
2. Clean task cancellation by `FlowId` in `Supervisor::close_flow` (marked as control-initiated
   so `FlowGuard` never counts it as a panic).
3. Clean UDP session eviction by `FlowId` in `DatagramStats::close_sessions`.

All routing metadata (`ActiveFlowRegistry` with RAII `Drop` guards on TCP `Upstream` and UDP
`DatagramTransport` wrappers, per-rule hit counters, candidate health aggregation) lives in
`daer-control` (Layer 3). `daer-relay` never imports `daer-ipc` or any routing concept.

### 6. New system invariant: `[INV-IPC-01]`

- **`[INV-IPC-01]` Local-Only Role-Scoped IPC Boundary**: The daemon exposes no HTTP/WebSocket
  control listener, never accepts configuration writes or arbitrary probe URLs over IPC, enforces
  read-only isolation on `/run/daer/status.sock` versus audited read-write control on
  `/run/daer/admin.sock`, and isolates `daer-ipc` in Layer 1 with zero transport/runtime
  dependencies.

## Negative Knowledge & Discarded Alternatives

- **Embedding an HTTP/WebSocket API inside `daer`.** Rejected again. A privileged eBPF daemon
  holding `CAP_NET_ADMIN`, `CAP_BPF`, and `CAP_SYS_ADMIN` must not expose a network HTTP/WS
  parser, auth layer, CORS, TLS, or static file server. Frontends connect as separate
  unprivileged processes over `/run/daer/admin.sock` or `/run/daer/status.sock`.
- **Keeping `/run/daer/control.sock` with a legacy `"snapshot\n"` compatibility shim.**
  Rejected. Retaining a misleading name and dual wire parsers creates permanent ambiguity and
  untested edge cases. Cleanly retiring `control.sock` in favor of `status.sock` aligns path,
  env var (`DAER_STATUS_SOCKET`), group (`DAER_STATUS_GROUP`), and CLI verb (`daer status`).
- **Allowing configuration edits or `daemon.stop` over `admin.sock`.** Rejected. Writing TOML
  over a delegated non-root socket turns any member of `DAER_ADMIN_GROUP` into an SSRF/network
  policy author; process lifecycle belongs to systemd.
- **Accepting custom probe URLs in `election.probe`.** Rejected. Preserves ADR-0047's SSRF
  boundary: probes use only config-validated settings or built-in defaults.
- **Per-flow diff streaming over IPC.** Rejected under Occam's Razor. Streaming thousands of
  short-lived flow diffs per second adds complexity and churn for minimal gain over
  `subscribe.metrics` + `subscribe.events` + on-demand `flows.list`.
- **Adding new top-level CLI verbs for every IPC method.** Rejected. `[INV-CLI-01]` remains
  exactly eight verbs; `daer status` and `daer elect` are CLI clients of `daer-ipc` v1.

## Consequences

- External Web panels, desktop clients, TUIs, and monitoring agents have a single, stable,
  language-agnostic, versioned local IPC contract with full monitoring, streaming, and control
  capabilities and strict privilege separation.
- `daer status` automatically queries `status.sock` (falling back to `admin.sock` when run by a
  delegated `DAER_ADMIN_GROUP` user without root, and finally to `state.json` when the daemon is
  stopped).
- `daer elect <ELECTION>` executes in a single atomic RPC and shows live health for every
  candidate, not only the currently effective node.
- Existing scripts or fixtures hardcoded to `/run/daer/control.sock` or the raw `"snapshot\n"`
  string are updated cleanly in the same change (`scripts/soak.py`, `tests/fixtures/readiness.py`,
  `tests/fixtures/lifecycle.sh`, `install/daer.service`, and reference documentation).
