---
id: ADR-0067
title: "Arc-shared rule indices, direct-to-arena DRB decoding, and parallel asset loading"
status: accepted
date: 2026-12-29
scope: [routing/domain, routing/ipset, routing/drb, control-plane/load]
supersedes: []
superseded_by: []
amends: [ADR-0032, ADR-0033]
---

# 0067. Arc-shared rule indices, direct-to-arena DRB decoding, and parallel asset loading

- Status: Accepted
- Date: 2026-12-29
- Deciders: daer maintainers
- Related: [ADR-0014](0014-drb-rule-binary-and-providers.md), [ADR-0031](0031-drb-v2-and-canonical-rules.md), [ADR-0032](0032-flat-front-coded-domain-table.md), [ADR-0033](0033-one-domain-table-two-vocabularies.md), [ADR-0066](0066-fast-transparent-shutdown.md)

---

## Context

[ADR-0032](0032-flat-front-coded-domain-table.md) promised that a decoded DRB domain table
would hold keys in one contiguous arena (*"one allocation per section rather than 110,045"*)
and [ADR-0033](0033-one-domain-table-two-vocabularies.md) promised one shared structure per
process with no per-generation rebuild.

Profiling a live daemon carrying 5 standard `.drb` rule sets (4.5 MiB on disk; 334,331 domain
patterns and 6,639 IPv4 intervals) showed the implementation had silently regressed from both
promises:

1. **~1.7 million unnecessary heap allocations during DRB decode**:
   - `DomainTable::decode_records` allocated a fresh heap `String` for every record just to
     keep `previous`, even though the previous key already lived contiguously at the tail of
     `arena`.
   - Every constructor (`decode_records`, `compile`, `from_classified`) eagerly populated
     `patterns: Vec<Box<str>>` by reversing labels (`Vec<&str>` + `join(".")`), formatting
     canonical spellings, and boxing every rule. The sole runtime consumer (`explain.rs`)
     prints at most **3** examples when an operator runs `daer route --why`.
2. **Deep-cloning rule indices on every generation build**:
   - Neither `DomainTable` nor `IpIndex` was `Arc`-backed. Lowering `rule-set(...)` /
     `domain-set(...)` deep-cloned all 334,331 `Box<str>` entries and all intervals on every
     generation build (`gen1`, `gen2`, and every `SIGHUP`), inflating 4.5 MiB of `.drb` files
     into **~98 MiB steady-state RSS** and **~151 MiB startup peak**, and stalling exit while
     freeing ~700,000 individual heap objects.
   - `DrbSet::to_ip_index` cloned `v4_intervals`/`v6_intervals` and eagerly decomposed every
     closed interval into minimal `IpNet` CIDRs on every generation build — even for IP rule
     sets positioned behind the kernel partition boundary that kernel LPM never reads.
3. **Sequential asset resolution**:
   - `resolve_rule_providers_with` decoded and SHA-256-verified `.drb` files one by one on a
     single thread, and `load_resolved_with_socket_config` waited for subscriptions to finish
     before starting local `.drb` decoding.

## Decision

1. **`DomainTable` is an immutable `Option<Arc<DomainTableInner>>` with zero stored pattern
   strings (Break Clean)**:
   - `DomainTableInner` holds only `records: Vec<Record>`, `arena: Vec<u8>`, and
     `rule_count: usize`. Empty tables normalize to `None` (zero allocations).
   - `DomainTable::patterns: Vec<Box<str>>` and `DomainTable::patterns()` are removed.
     Diagnostic consumers (`explain.rs`) call `DomainTable::rule_count()` and
     `DomainTable::iter_spellings().take(SHOWN)`, allocating only for the 3 displayed entries.
   - `DomainTable::decode_records` expands front-coded keys directly into `arena` via
     `Vec::extend_from_within` after validating UTF-8 and character boundaries — 3 allocations
     total per artifact instead of ~1.7 million.
   - `reverse_labels` writes directly into one pre-sized `String` via `rsplit('.')`, and
     `iter_rules` uses a stack-allocated scope array instead of a per-record `Vec`.
2. **`IpIndex` is an immutable `Option<Arc<IpIndexInner>>` with lazy CIDR decomposition, and
   `DrbSet` owns it directly**:
   - `IpIndex::from_intervals` stores only `(v4, v6)` and an empty `OnceLock<Vec<IpNet>>`.
     Minimal CIDRs are decomposed at most once on first `prefixes()` access (only when kernel
     LPM compilation compiles a rule before the partition boundary, or during `daer route --why`).
   - `DrbSet` stores `ips: IpIndex` directly (symmetric with `domains: DomainTable` per
     ADR-0033), exposing `v4_intervals()` / `v6_intervals()` accessors and returning an `O(1)`
     `Arc` clone from `to_ip_index()`.
   - `PartialEq` for interval-backed `IpIndex` compares `(v4, v6)` (with `Arc::ptr_eq` fast
     path) without triggering lazy CIDR decomposition.
3. **Parallel rule-provider decoding overlapped with subscription resolution**:
   - `resolve_provider_list_with` decodes multi-file rule providers concurrently on Tokio's
     blocking pool (`spawn_blocking`) and fetches HTTP providers concurrently while preserving
     exact declaration order in `RuleProviderResolution::providers`.
   - `load_resolved_with_socket_config` runs `resolve_subscriptions_with` and
     `resolve_provider_list_with` concurrently via `tokio::join!`.

## Negative Knowledge & Discarded Alternatives

- **Skipping DRB payload SHA-256 verification on local files**: rejected. Front-coding couples
  every record to its predecessor ([ADR-0032](0032-flat-front-coded-domain-table.md)); SHA-256
  is the corruption gate, and parallelizing it across cores reduces 4.5 MiB verification to a
  few milliseconds.
- **Keeping `DomainTable::patterns(&self) -> &[Box<str>]` behind a `OnceLock`**: rejected.
  Nothing in the runtime or CLI needs a materialized slice of 334,331 boxed strings; a lazy
  iterator (`iter_spellings()`) is simpler, allocation-minimal, and impossible to misuse.

## Consequences

- **Memory**: steady-state and peak daemon RSS drop dramatically (no 2× copy of 334k `Box<str>`
  diagnostic strings and no eager CIDR arrays for deferred IP sets).
- **Latency**: DRB decoding drops by an order of magnitude, per-generation router lowering
  becomes `O(1)` for rule-set references (`Arc::clone`), `SIGHUP` reloads complete in single-digit
  milliseconds, and shutdown no longer frees hundreds of thousands of heap allocations.
- **Verification**: enforced by unit tests in `daer-routing::domain` (Arc sharing, empty
  canonicalization, split-UTF-8 negative control, `iter_spellings`/`rule_count` parity),
  `daer-routing::ipset` (Arc sharing and lazy CIDR deferral verified before/after `prefixes()`),
  and `daer-control::rule_provider` (parallel declaration-order preservation).
