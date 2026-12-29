# Subscriptions

A subscription is a URL that returns a list of node links. `daer` fetches it while loading the
configuration, decodes the body, and appends the parsed nodes to the same pool as inline
`[[node]]` tables. The daemon and every diagnostic use the same resolver.

---

## 1. Minimal subscription

```toml
[[subscription]]
name = "panel"
url = "https://panel.example.com/api/subscribe?token=..."
persist = true
```

Each table requires `name` and `url`. The `sub(...)` filter matches the name, which
also determines the cache key. `persist = true` keeps the last successful node list beside the configuration.

---

## 2. Wire formats

The decoder tries these formats, in this order:

1. **SIP008** holds Shadowsocks servers in a JSON object with a `servers` array.
2. **Plain text** contains one link per line. Blank lines and comments starting with `#` or `//` are skipped.
3. **Base64** wraps the text list using the standard or URL-safe alphabet, with or without padding.

A line that looks like a link but cannot be parsed is reported and skipped. It is never
silently treated as a usable node. A body that matches none of the formats fails with the
formats that were tried.

---

## 3. Node naming and provenance

Every node imported from a subscription is normalized to a canonical Unicode-safe kebab-case
slug under the reserved `@<subscription>:<slug>` namespace (ADR-0058):

| Source | Canonical Name |
| :--- | :--- |
| Link has `#US VIP 01` | `@panel:us-vip-01` |
| Link has `#🇭🇰 香港 01 \| IPLC` | `@panel:香港-01-iplc` |
| No fragment / empty slug | `@panel:node-<index>` (1-based) |
| Duplicate slug in same subscription | `@panel:<slug>-2`, `@panel:<slug>-3`, … |

The subscription tag is kept as provenance, so a group can select only that panel:

```toml
[[group]]
name = "panel-pool"
filters = ["sub(panel)"]
```

Inline nodes are loaded first; subscription nodes are appended. A duplicate node name is
still an error: the pool requires unique names because `detour` names exactly one node.

---

## 4. Cache location and failure policy

`persist = true` writes:

```text
<configuration-directory>/persist.d/<sanitized-name>.sub
```

Example:

```text
/etc/daer/persist.d/panel.sub
```

Each private JSON snapshot contains the original ordered link list, panel metadata and
the successful fetch time in Unix seconds. Rejected link slots preserve name suffixes.
The loader rechecks every link on replay and reports the cache source and fetch time.
Snapshots require the wire format, decode rejection count and fetch time.
Refresh online once to replace older line caches or incomplete JSON snapshots.

A failed fetch, undecodable response or list with zero supported nodes triggers cache
replay. If replay cannot supply a supported node, loading fails. A partial response
can replace a cache only after detours, routed candidate pools and providers validate.
An empty routed pool fails the load and leaves the previous cache untouched. Fix the
filter or the upstream list before reloading. A cache write failure produces a warning.

The cache key uses the subscription name. Characters that previously collided, including
Unicode names mapped to underscores, now use percent encoding. Refresh online once if
your key changed. Use distinct names for distinct providers.

`persist.d/` contains credentials. Treat it like the configuration, not like disposable cache.

---

## 5. Detour for every node

A subscription link cannot carry a `detour`; the chain is declared next to the subscription:

```toml
[[subscription]]
name = "panel"
url = "https://panel.example.com/api/subscribe?token=..."
detour = "local-socks"
```

Every node from that subscription then uses `local-socks` as its inner server leg. The target
must be an inline node or another subscription node, and the chain must remain a DAG.

---

## 6. Reload and refresh

Subscriptions are resolved on load and on every reload (`SIGHUP`). There is no independent
refresh timer in the daemon. To refresh a panel list, reload the configuration; to test the
panel without restarting, run:

```bash
daer check -c /etc/daer/config.toml --nodes
```

The check performs the same fetch and reports supported and rejected counts.
It can refresh the cache. Use `daer probe election <name>` to test live connectivity.

A link with `udp=0`, `udp=false` or `udp=no` disables datagrams. `1`, `true` and `yes`
leave the transport policy in force. Invalid or duplicate UDP options reject the link.
A request for TCP Fast Open (`tfo=1`) or a fingerprint outside the supported TLS layer
produces a warning. Other vendor extensions can be ignored. See
[Group filters](groups-and-elections.md#1-group-filters) for capability selection.

---

## 7. Security notes

- Put the token-bearing file at mode `0600`.
- Do not paste the URL into a log, an issue, or a commit.
- If the token leaks, rotate it at the panel; the cache and the configuration both need the
  new URL.
- A subscription is an input to the node pool, not a trust boundary. A link this build cannot
  speak is listed as unsupported rather than silently downgraded to `direct`.
