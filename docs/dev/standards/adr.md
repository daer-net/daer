# Architecture decision records

## 1. Scope

Apply the [project decision criteria](../../governance.md#decisions). This standard defines the local record format and lifecycle.

## 2. In-Place Lifecycle

ADRs follow an in-place lifecycle. When an architecture evolves, existing records are not deleted:

```text
  ┌───────┐      ┌──────────┐      ┌────────────┐
  │ Draft │ ───> │ Accepted │ ───> │ Superseded │
  └───────┘      └──────────┘      └────────────┘
      │
      v
  ┌──────────┐
  │ Rejected │
  └──────────┘
```

- **`draft`**: Under review and experimentation.
- **`accepted`**: Ratified and actively binding in current releases.
- **`superseded`**: Replaced by a successor ADR (must explicitly link `superseded_by: ADR-NNNN`).
- **`rejected`**: Deliberated but rejected, preserving negative knowledge.

---

## 3. ADR Frontmatter Schema & Template

New ADRs are numbered sequentially with a four-digit zero-padded index (for example `0011-topic.md`), placed in the repository's ADR directory, and registered in its ADR index. Use the following template:

```markdown
---
id: ADR-NNNN
title: "Imperative statement of the architectural decision"
status: accepted # draft | accepted | superseded | rejected
date: YYYY-MM-DD
scope: [subsystem/topic, boundary/category]
supersedes: [] # e.g. [ADR-XXXX]
superseded_by: [] # e.g. [ADR-YYYY]
---

# NNNN. Imperative statement of the decision

- Status: Accepted
- Date: YYYY-MM-DD
- Deciders: [Author / Team]
- Related: [ADR-XXXX](XXXX-topic.md)

## Context

What problem are we solving? What are the physical, operational, or architectural constraints?

## Decision

The clear, unambiguous decision made, stated as rules and boundaries.

## Negative Knowledge & Discarded Alternatives

What alternatives were considered and why were they rejected? What failure modes were observed?

## Consequences

What becomes easier, what becomes harder, and what follow-ups are created?
```

Repository-specific decisions, identifiers, and enforcement commands belong in the repository's own ADRs, not in this neutral standard.
