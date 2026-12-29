# Groups and Elections

A **group** is a candidate pool. An **election** is a routing target that selects one node
from that pool (or from one explicit node). Rules and `fallback` name elections, never groups.

```text
group (resource) ──▶ election (selection policy + probe) ──▶ one node per connection
```

---

## 1. Group filters

```toml
[[group]]
name = "proxy-pool"
filters = ["sub(panel) && !server('127.0.0.1', '::1', 'localhost')"]
```

- Multiple `filters` entries are **OR**-ed.
- Conditions inside one filter are **AND**-ed with `&&`.
- `!` inverts a condition.
- `name(...)` matches the node name. It accepts a bare value (exact), `keyword:`, or
  `regex:`.
- `remark(...)` matches the original decoded node remark before ID normalization.
  It supports exact values, `keyword:` and `regex:`. For example,
  `!remark(regex: '(?i)香港|🇭🇰|hong[ _-]*kong|(^|[^a-z])hkg?([^a-z]|$)')`
  excludes common Hong Kong labels. An unlabeled node passes this exclusion.
- `sub(...)` matches the subscription name. It accepts a bare value or `regex:`.
- `server(...)` matches a configured host without its port or IPv6 brackets. It does no DNS lookup.
- `protocol(...)` matches the protocol spelling in `check --nodes`, for example `ss`, `vless` or `hysteria2`.
  Both server and protocol accept exact values or `regex:`.
- `udp(true)` and `udp(false)` test general UDP capability, including provider restrictions.
  A selected Vision node may still deny UDP/443. Use a separate pool such as
  `sub(panel) && protocol(hysteria2) && udp(true)` for an explicit UDP/443 route.
- `filters = []` selects every node.

The loader rejects any election referenced by a rule or default that has zero candidates.
Unused empty pools produce warnings.

An annotation carries a value into the selected node:

```toml
[[group]]
name = "preferred"
filters = [
    { match = "sub(panel) && name(keyword: 'HK')", annotate = { add_latency = "-500ms" } },
]
```

`add_latency` shifts the measured latency used by the election. It is a preference, not a
priority override: a dead node still leaves the alive set.

---

## 2. Elections

Exactly one of `group` or `node` is required.

```toml
[[election]]
name = "proxy"
group = "proxy-pool"
type = "min"
mode = "url"
url = "https://www.gstatic.com/generate_204"
```

| `type` | Selection |
| :--- | :--- |
| `manual` | Fixed singleton (`node = "..."`) or manual selection pool (`group = "..."` with optional `default = "..."`, resolved via `cache -> default -> first`, ADR-0057). |
| `random` | Random alive candidate. |
| `min` | Lowest last measured latency. Reacts fastest to a spike. |
| `min-avg10` | Lowest average of the last 10 samples. |
| `min-moving-avg` | Lowest moving average, with `tolerance` as a switch threshold. |

Probe fields belong to the election; absent fields use built-in defaults:

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `mode` | `server` | `server` (port reachability) or `url` (end-to-end through the node). |
| `url` | unset | Required for `url` mode. |
| `method` | `HEAD` | `HEAD` or `GET`. |
| `udp-dns` | built-in resolvers | Server-mode DNS targets. In URL mode the default is empty. Explicit targets require a UDP round trip through the candidate. |
| `interval` | `30s` | Probe cadence. A latency election must keep probing enabled. |
| `timeout` | `5s` | Per-probe deadline. |
| `tolerance` | `0s` | Moving-average switch threshold; only valid for `min-moving-avg`, may be negative. |

A `manual` election is never probed and rejects these keys. Use `daer probe election <ELECTION>`
or `daer probe node` for an on-demand measurement.

For latency elections, use `mode = "url"` with a reliable HTTPS endpoint.
The scheduler immediately probes through each candidate, including domain-named
servers. Automatic selection requires a 2xx result and removes failed candidates.
Choose an origin reachable from every intended region. An outage there can leave
the election empty. For an election carrying datagrams, add `udp-dns = ["1.1.1.1:53", "8.8.8.8:53"]`
to require a response from at least one listed resolver through the same node.
This verifies UDP DNS reachability. UDP/443 still follows the destination policy.
Offline `daer route` has no samples. Use `daer status --nodes` for live health.

---

## 3. Manual elections and runtime selection

A group is optional for a fixed singleton node:

```toml
[[election]]
name = "local"
node = "local-socks"
type = "manual"
```

For a subscription-backed manual selection pool (never auto-switches, with an optional
`default` fallback):

```toml
[[election]]
name = "proxy"
group = "proxy-pool"
type = "manual"
default = "@panel:japan-vip-01"
```

Select or override a candidate at runtime (persisted under `/var/lib/daer/elections.json`,
automatically falling back to `default` / first candidate if the cached node disappears):

```bash
daer elect proxy
daer elect proxy @panel:netherlands
daer elect proxy --reset
```

---

## 4. A realistic subscription pool

```toml
schema = 6

[[subscription]]
name = "panel"
url = "https://panel.example.com/api/subscribe?token=..."
persist = true

[[group]]
name = "auto"
filters = ["sub(panel) && !server('127.0.0.1', '::1', 'localhost')"]

[[election]]
name = "proxy"
group = "auto"
type = "min"
mode = "url"
url = "https://www.gstatic.com/generate_204"
```

The server filter excludes the listed loopback addresses even when the panel renames its advert.
To send UDP/443 through Hysteria2, append the following policy to the example above.
It requires at least one matching Hysteria2 node. In an existing configuration, merge
the routing settings and place the rule before any broader QUIC block.

```toml
[[group]]
name = "quic-pool"
filters = ["sub(panel) && protocol(hysteria2) && udp(true) && !server('127.0.0.1', '::1', 'localhost')"]

[[election]]
name = "quic"
group = "quic-pool"
type = "min"

[routing]
default = "proxy"

[[routing.rule]]
match = "l4proto(udp) && dport(443)"
action = "quic"
```

Inspect the two candidate lists and the UDP decision without opening proxy connections.

```bash
daer probe election proxy --list
daer probe election quic --list
daer route 192.0.2.1:443 --udp --why
```

---

## 5. What a group does not do

A group carries no selection rule and no probe. It cannot be a routing target, a detour hop,
or a health-policy owner. Those belong to an election or to a node. A node outside every group
remains available to a singleton election.
