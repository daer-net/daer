---
id: ADR-0062
title: "Validate subscription candidates before publishing snapshots"
status: accepted
date: 2026-12-29
scope: [control-plane/subscription, outbound/selection, cli/diagnostics]
supersedes: []
superseded_by: []
---

# 0062. Validate subscription candidates before publishing snapshots

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0006](0006-wiring-ownership.md), [ADR-0058](0058-canonical-node-identifiers-and-subscription-namespace.md), [ADR-0059](0059-datagram-admission.md)

## Context

An HTTP 200 response containing an unknown scheme used to replace the last working
cache. The importer counted links, the election builder silently discarded unsupported
transports and the deployment gate could pass with zero candidates. An otherwise
valid response can also remove the last node matched by a region filter.

## Decision

1. The outbound layer fetches and decodes a document. The configuration layer parses
   URI options. The control plane assigns IDs in source order, checks transport
   construction without opening a connection and reports rejected entries by count.
   Reserve rejected link positions so diagnostic IDs survive cache replay.
2. Every subscription must supply at least one supported node. Retry a failed fetch,
   undecodable document or wholly unusable list once from its own persisted snapshot.
   Apply identical validation on replay. Keep supported entries from a partial response.
3. Compile group membership and election inputs through one candidate planner for
   loading, runtime generation construction and probes. Reject an empty election
   referenced by a rule or the default. Warn for idle resources. Validate detours
   against the assembled graph. A policy mismatch rejects the load and preserves the
   previous snapshot. Operators must be able to detect a broken filter.
4. The loader publishes each pending snapshot after subscription, graph, candidate
   and provider validation. A private, uniquely created temporary file holds links,
   panel metadata and fetch time together. Sync and rename per tag. Report persistence
   errors while keeping live candidates usable. The cache records subscription inputs.
   Its lifetime is independent of host readiness, kernel attachment and live health.
5. A URI can disable datagrams. A positive hint cannot grant a missing capability.
   Group filters may select by server, protocol, general UDP capability and provider
   remark. Match the decoded remark separately because canonical IDs discard flags
   and punctuation. Remarks express provider labels and cannot prove geography. The
   selected transport still decides destination admission under ADR-0059.
   Report unsupported TCP Fast Open and inapplicable fingerprint hints. Generic
   socket options remain owned by netune.

## Negative Knowledge & Discarded Alternatives

- Retrying another candidate after a Vision denial would bypass an explicit port
  policy and could defeat a manual pin. Use a separate election and a routing rule.
- A blanket loopback ban would break local forwarding chains. Operators can exclude
  specific server literals without trusting provider labels.
- Rejecting every unknown panel parameter would discard working nodes for unrelated
  vendor extensions. Reject malformed or duplicate UDP restrictions and report known
  unsupported hints. Never include raw response previews in diagnostics.
- Health probes during load would couple a deterministic deployment check to remote
  reachability. Explicit probes and runtime health own that question.

## Consequences

An empty routed pool now fails at load time. The starter configuration blocks
unmatched traffic until an operator enables the proxy election. Require named `[[subscription]]` tables and
use `sub(...)` as the sole subscription predicate. Remove bare URLs, implicit names
and predicate aliases so identity is explicit across filtering and replay.
Reject unknown protocols at parsing. Only typed endpoints enter the node model.
Escape ambiguous tag characters to prevent cross-subscription restores.
Line caches lack provenance and rejection counts. Replacing one or changing a key
requires a successful online refresh before offline use.
Atomicity applies to each file. Multiple subscription files have no joint filesystem
transaction. [Integration tests](../../tests/integration/control_subscription.rs)
exercise failed replacements, replay, metadata, candidate filtering and UDP policy.
