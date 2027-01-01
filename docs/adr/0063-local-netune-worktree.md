---
id: ADR-0063
title: "Verify netune provenance per daer worktree"
status: accepted
date: 2026-12-29
scope: [development/dependencies, release/integrity]
supersedes: []
superseded_by: []
---

# 0063. Verify netune provenance per daer worktree

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0002](0002-netune-boundary.md), [ADR-0010](0010-reality-client-ownership.md)

## Context

Testing a transport change requires the consumer to use the sibling source. A single
package patch can leave a second copy of a shared connector or trace type in the
graph. Matching package versions alone cannot establish the source of a build.

## Decision

The primary checkout pins the netune Git tag and exact lock revision. A linked
worktree on `local` consumes the same manifests and an ignored Cargo include.
[The patch template](../../.cargo/local.toml.example) covers every resolved netune
package. Each checkout owns its target, working lock, credentials and cache.
The local lock remains unstaged. A locked metadata check verifies every package
path or the common tagged revision. CI always checks the release graph.

Keep proxy authentication, subscription intent and datagram admission in daer.
General socket, TLS, QUIC and HTTP behavior belongs to netune. Reproduce shared
transport defects at the owning layer before changing either public API.

## Negative Knowledge & Discarded Alternatives

- Editing workspace manifests per machine makes a local path easy to publish.
- Sharing targets obscures artifact identity. Hiding the lock with Git index flags
  also obscures real release changes.
- Two repositories for daer would duplicate history and complicate promotion.

## Consequences

Run [the worktree checks](../dev/guides/local-worktree.md) on both sides.
A new netune dependency requires a reviewed template update. A local success
cannot substitute for a pinned build. Worktrees share Git history and the host
network. [ADR-0064](0064-isolated-verification.md) covers network isolation.
