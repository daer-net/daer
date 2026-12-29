# Local IPC Reference (`daer-ipc` v1)

Authoritative specification of `daer`'s local Unix-socket control and monitoring plane
([ADR-0068](../adr/0068-unified-local-ipc-plane.md)).

`daer` deliberately exposes **no** HTTP or WebSocket server. Companion frontends (Web panels,
desktop clients, TUIs, telemetry exporters) run as separate unprivileged processes and speak
this NDJSON v1 contract over Unix domain sockets. Rust companions may depend directly on
`crates/daer-ipc` (Layer 1, `serde` + `serde_json` only).

---

## 1. Socket Topology & Authorization

| Socket | Default Mode | Opt-in Group Delegation | Override Env | Scope |
| :--- | :--- | :--- | :--- | :--- |
| `/run/daer/status.sock` | `0600 root:root` | `DAER_STATUS_GROUP` → `0660 root:<group>` | `DAER_STATUS_SOCKET` | **Read-only.** Rejects every write method with `permission_denied`. |
| `/run/daer/admin.sock` | `0600 root:root` | `DAER_ADMIN_GROUP` → `0660 root:<group>` | `DAER_ADMIN_SOCKET` | **Read + Write.** Full superset of `status.sock` plus all audited mutations. |

Directory traversal policy for `/run/daer`:

- No delegation env configured: `0700 root:root`.
- One group (or both resolving to the same GID): `0710 root:<gid>` (search-only).
- Two distinct groups: `0711 root:root` (search-only; never listable).
- Private files (`/run/daer/state.json`, `/run/daer/events.jsonl`, `/run/daer/daer.lock`) always
  remain `0600 root:root`.

Every mutating call on `/run/daer/admin.sock` records the caller's kernel-authenticated
`SO_PEERCRED` (`peer_uid`, `peer_pid`) in the structured event log.

---

## 2. Wire Framing (NDJSON v1)

Transport: `AF_UNIX`, `SOCK_STREAM`.
Encoding: **NDJSON** — one UTF-8 JSON object per line terminated by `\n` (LF).
Maximum single request frame size: **16,384 bytes** (`16 KiB`).

### Request Envelope

```json
{"v":1,"id":1,"method":"status.snapshot","params":{}}
```

- `v` (required `u32`): must equal `1`.
- `id` (optional `i64 | string`): echoed verbatim in responses and stream frames.
- `method` (required `string`): method name from §3.
- `params` (optional JSON object): defaults to `{}`. Unknown fields are rejected.

### Unary Response Envelope

Success:
```json
{"v":1,"id":1,"ok":true,"generation":"gen2","result":{}}
```

Error:
```json
{"v":1,"id":1,"ok":false,"generation":"gen2","error":{"code":"permission_denied","message":"...","remediation":"..."}}
```

Connections support both **one-shot** calls (send 1 line, read 1 line, close) and **persistent
reuse** across multiple unary calls (30 s idle timeout; 5 s first-request deadline).

### Stream Push Envelope (`subscribe.*`)

Sending a `subscribe.*` method upgrades the connection to server push:

1. Daemon sends one unary acknowledgment line:
   `{"v":1,"id":"m1","ok":true,"generation":"gen2","result":{"subscribed":true,"topic":"metrics","interval_ms":1000}}`
2. Daemon pushes NDJSON event frames until the client disconnects or the daemon stops:
   `{"v":1,"id":"m1","event":"metrics","seq":1,"ts_ms":1767016000000,"data":{...}}`
3. If a slow event subscriber overflows the bounded ring (`512` events), the daemon emits an
   explicit lag notice:
   `{"v":1,"id":"e1","event":"lagged","ts_ms":1767016001000,"skipped":14}`

### Concurrency & Backpressure Limits (Per Socket)

- Unary RPC pool: `16` concurrent connections (`5 s` execution deadline; `30 s` for
  `election.probe` and `daemon.reload`).
- Stream pool: `8` concurrent subscriptions (isolated from unary permits so dashboards never
  starve `daer status` / `daer elect`).
- Per-frame stream write timeout: `2 s` (stalled subscribers are disconnected cleanly).

---

## 3. Method Catalog

### Read-Only Methods (`status.sock` and `admin.sock`)

| Method | Params | Summary |
| :--- | :--- | :--- |
| `system.info` | `{}` | Protocol version, daemon version, `run_id`, `pid`, `uptime_secs`, `generation`, `socket_scope`, allowed `methods`, and `config_path` (path only). |
| `status.snapshot` | `{}` | Live `StatusSnapshot` (`schema = 1`) assembled on demand from atomics + cached BPF counters, including live TCP & UDP `to_upstream`/`to_client` bytes. |
| `nodes.list` | `{ subscription? }` | Full node catalog with protocol, security, UDP capability, owning `elections`, `elected_by`, and cached `health` across all probed candidates. |
| `groups.list` | `{}` | Every resource pool (`name`, `candidates`, `elections`). |
| `elections.list` | `{ election? }` | All elections (or one named election) with full ordered `candidate_list` and per-candidate live health (`alive`, `latency_us`, `in_cooldown`, `probed`). |
| `rules.list` | `{}` | Compiled rules (`index`, `name`, `text`, `action`, `kernel_offloaded`, `userspace_hits`), `fallback`, `policy_hash`, and kernel deferral reason. |
| `assets.status` | `{}` | Subscription and rule-provider load/refresh status (counts, source, timestamps, errors — **never raw URLs or credentials**). |
| `flows.list` | `{ l4?, election?, node?, limit? }` | Active TCP flows and UDP sessions (`flow_id`, `l4`, `generation`, `source`, `destination`, `domain`, `domain_source`, `process`, `rule`, `outbound`, `node`, `started_at_ms`, `to_upstream`, `to_client`). |
| `route.explain` | `{ destination, source?, domain?, protocol?, include_trace? }` | Evaluates a target against the **live running generation** including current overrides and node health. |
| `subscribe.metrics` | `{ interval_ms? }` | Pushes `MetricsSample` every `interval_ms` (default `1000`, clamped `250..=60000`) with computed TCP/UDP `tx_bps`/`rx_bps`, occupancy, DNS, RSS, and FDs. |
| `subscribe.events` | `{ min_level?, codes?, flow_id? }` | Pushes live structured diagnostic events from the daemon's bounded broadcast tap (zero overhead when no subscribers exist). |

### Administrative Methods (`admin.sock` Only)

| Method | Params | Summary |
| :--- | :--- | :--- |
| `election.set` | `{ election, node, close_existing? }` | Pins `election` to candidate `node`, persists atomically to `/var/lib/daer/elections.json`, and optionally closes active flows on that election. |
| `election.reset` | `{ election, close_existing? }` | Removes a runtime override atomically and optionally closes active flows on that election. |
| `election.probe` | `{ election, node? }` | Actively probes candidates of a config-declared election (or one named candidate) using the election's declared probe settings (or built-in defaults for manual elections) with `SO_MARK`, updating live router health. Never accepts arbitrary URLs. |
| `flows.close` | `{ flow_id?, election?, node?, all? }` | Cleanly closes matching active TCP flows and UDP sessions (empty filter rejected). Never inflates `flows.panicked`. |
| `daemon.reload` | `{ scope? }` | Synchronously reloads the daemon's configured file (`scope = "all"` or `"rule_providers"`) through the same single-flight pipeline as `SIGHUP`, returning structured `DaemonReloadResult` or `reload_rejected`. |

---

## 4. Stable Error Codes

`unsupported_version`, `invalid_request`, `unknown_method`, `permission_denied`, `not_found`,
`election_rejected`, `reload_rejected`, `reload_in_progress`, `probe_failed`,
`probe_in_progress`, `stream_limit_reached`, `timeout`, `internal`.

---

## 5. Quick CLI / `socat` Examples

```sh
# Handshake & capability discovery
printf '{"v":1,"id":1,"method":"system.info"}\n' | socat - UNIX-CONNECT:/run/daer/status.sock

# Live status snapshot
printf '{"v":1,"id":2,"method":"status.snapshot"}\n' | socat - UNIX-CONNECT:/run/daer/status.sock

# Stream 1-second real-time throughput metrics
printf '{"v":1,"id":"m","method":"subscribe.metrics","params":{"interval_ms":1000}}\n' \
  | socat - UNIX-CONNECT:/run/daer/status.sock

# Pin election and close existing flows on that election
printf '{"v":1,"id":3,"method":"election.set","params":{"election":"proxy","node":"hk-01","close_existing":true}}\n' \
  | socat - UNIX-CONNECT:/run/daer/admin.sock

# Trigger synchronous reload
printf '{"v":1,"id":4,"method":"daemon.reload","params":{"scope":"all"}}\n' \
  | socat - UNIX-CONNECT:/run/daer/admin.sock
```
