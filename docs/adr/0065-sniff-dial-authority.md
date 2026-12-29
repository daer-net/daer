---
id: ADR-0065
title: "Separate routing domain sniffing from proxy dial authority"
status: accepted
date: 2026-12-29
scope: [control-plane/routing, dns/snooper, config/schema, security/authority]
supersedes: []
superseded_by: []
amends: [ADR-0050]
---

# 0065. Separate routing domain sniffing from proxy dial authority

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0050](0050-domain-acquisition-is-explicit.md), [ADR-0054](0054-transparent-dns-interception.md), [ADR-0055](0055-direct-fake-ip-unwrapping.md), [ADR-0064](0064-isolated-verification.md)

## Context

[ADR-0050](0050-domain-acquisition-is-explicit.md) made payload sniffing an explicit
routing policy, and [ADR-0055](0055-direct-fake-ip-unwrapping.md) kept literal
destination IPs authoritative for `direct` outbounds unless the IP came from Fake-IP.
The proxy outbound path (`Router::dial_with_outcome` and
`Router::open_datagram_with_outcome`), however, unconditionally replaced the flow's
destination address with any recovered `domain`, regardless of whether that name came
from Fake-IP, `DnsSnooper`, or payload sniffing.

That conflation caused silent destination hijacking whenever a client deliberately
connected to a real IP whose TLS SNI or HTTP `Host` differed from the address:

1. **Nested proxies and active probes**: A client or unmarked `daer probe` / `xray`
   dialing a VLESS REALITY server (`154.64.241.190:443`, SNI `pypi.org`, or
   `45.76.47.177:443`, SNI `apple.com`) or a VLESS WebSocket server with custom SNI
   (`132.145.111.254:443`, SNI `apple.com`) was transparently intercepted, sniffed,
   and dialed to the decoy origin (`pypi.org:443` / `apple.com:443`) instead of the
   proxy server. All 16 REALITY nodes failed certificate/authentication checks and the
   WebSocket node received HTTP 404 from `apple.com`.
2. **TLS ECH, custom CDN IPs, and `/etc/hosts`**: Any flow whose outer SNI or `Host`
   does not resolve to the client's chosen IP (such as ECH `cloudflare-ech.com`) was
   redirected away from the intended server.
3. **L7-to-L3 authority confusion**: An untrusted payload header could redirect a
   proxied TCP or UDP flow to an arbitrary hostname without DNS corroboration.

At the same time, non-Fake-IP deployments behind poisoned domestic DNS resolvers
rely on sending the domain name to the proxy when `DnsSnooper` observed that domain
resolve to the destination IP — including when two blocked domains share the same
poisoned address and payload sniffing disambiguates which DNS candidate the flow
belongs to.

## Decision

This decision ratifies **`[INV-DOMAIN-02]`** and amends
[ADR-0050](0050-domain-acquisition-is-explicit.md): **routing domain acquisition and
proxy dial authority are governed by domain provenance, and uncorroborated payload
sniffing does not rewrite the proxy dial destination by default.**

1. **DNS corroboration on ambiguous snooper hits**:
   `daer_dns::DnsSnooper::contains(client, resolved, domain)` checks whether a sniffed
   domain is a live candidate in the snooper's set for `(client, resolved)`.
   `NamedDetail::Sniffed` records `dns_corroborated: bool`, set to `true` only when
   `DomainLookup::Ambiguous` fell back to sniffing and the sniffed name belongs to
   that candidate set.
2. **Single provenance-gated proxy authority function**:
   Both TCP (`Router::dial_with_outcome`) and UDP (`Router::open_datagram_with_outcome`)
   derive the proxy dial target through `DomainOutcome::proxy_authority`:
   - `DomainSource::FakeIp` — always dials `domain:port` (synthetic IP is undialable).
   - `DomainSource::DnsSnooper` — always dials `domain:port` (client resolved this
     domain through `daer-dns`).
   - `DomainSource::Sniff` with `dns_corroborated = true` — always dials `domain:port`
     (payload sniffing disambiguated an observed DNS mapping, preserving anti-poisoning
     on shared bogus IPs and shared CDNs).
   - `DomainSource::Sniff` with `dns_corroborated = false` — uses the sniffed name for
     `domain(...)` routing rules only and dials the client's literal `destination`
     (`ip:port`), unless `[routing.sniff] override-destination = true`.
   - `DomainOutcome::Unnamed` — dials the client's literal `destination`.
3. **Explicit opt-in for sniff-only deployments**:
   `[routing.sniff]` gains an optional boolean `override-destination` (default `false`).
   Like `timeout`, it is rejected by `daer-config` and `DomainPlan::build` unless
   `enabled = true`.

## Negative Knowledge & Discarded Alternatives

- **Never rewriting proxy authority on sniff (even when DNS-corroborated)**: rejected.
  In non-Fake-IP mode with a domestic upstream (`alidns`), multiple blocked domains
  frequently collide on the same poisoned IP in `DnsSnooper`. Refusing to dial the
  disambiguated DNS candidate would break browsing on shared poisoned IPs.
- **Unconditionally rewriting proxy authority on sniff (previous behavior)**: rejected.
  Breaks REALITY, custom-SNI proxies, TLS ECH, CDN clean IPs, and `/etc/hosts`, and
  allows untrusted L7 headers to hijack L3/L4 destinations.
- **Allowlisting specific proxy ports or SNIs**: rejected. Violates KISS and breaks
  as soon as any non-443 port, new ECH outer name, or custom SNI is used. Provenance
  (DNS-corroborated vs uncorroborated) answers the root question directly.

## Consequences

- `domain(...)` routing rules continue to match sniffed TLS SNI, HTTP `Host`, and
  QUIC Initial SNI identically to before.
- Non-Fake-IP deployments using `daer-dns` retain full anti-DNS-poisoning protection
  for both unique and ambiguous poisoned IPs.
- Uncorroborated flows (literal-IP REALITY, custom-SNI WebSocket/TLS, ECH, DoH,
  `/etc/hosts`, `curl --resolve`) reach their intended destination IP through the
  proxy instead of being hijacked to a decoy or outer SNI.
- Deployments without `[dns]` that intentionally rely on sniffing to bypass external
  DNS poisoning must opt in explicitly via `[routing.sniff] override-destination = true`.
- Verified by unit tests in `daer-dns`, `daer-config`, and `daer-control` (TCP and
  UDP), and end-to-end SOCKS5 capture tests in
  [control_sniff_route.rs](../../tests/integration/control_sniff_route.rs).
