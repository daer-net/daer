// SPDX-License-Identifier: AGPL-3.0-only

//! Domain matching over one flat, sorted, front-coded table.
//!
//! # Vocabulary
//!
//! Two pattern kinds, because they are the two questions a routing rule can ask:
//!
//! * `=name`   — does this exact name appear?
//! * `name`    — is this name, or any name under it, listed? A leading dot
//!   (`.name`) narrows that to subdomains only.
//!
//! `keyword:` and `regex:` were removed (ADR-0032, ADR-0033). They existed because the V2Ray
//! geodata format had four domain codes and each got its own engine; the routing hot path
//! carried an Aho-Corasick automaton and a regex set for a corpus in which the measured
//! distribution was 99.99% suffix, zero keyword, and eight regexes across every published set.
//! Substring and regex matching are a *data-cleaning* concern: expand them upstream, into the
//! `.rules` a producer compiles. Anything a routing rule needs to express, it can express as
//! full and suffix patterns.
//!
//! # Structure
//!
//! One table, sorted by **reversed label** (`www.example.com` → `com.example.www`) and
//! front-coded: each record stores only the bytes it adds to its predecessor. Reversed-label
//! order is what makes both properties work at once:
//!
//! * **size** — sibling names share their TLD and often their domain, and sorting puts them
//!   next to each other, so the shared bytes are stored once;
//! * **lookup** — every suffix that could cover a name is a *label-boundary prefix* of that
//!   name's reversed key, so the query is a handful of binary searches rather than a trie walk
//!   or a scan.
//!
//! Keys live in a single arena rather than one `String` each, so a binary search walks
//! contiguous memory instead of chasing 110,000 separate allocations.
//!
//! # Cost model
//!
//! A `DomainTable` is built once per generation and read once per connection (the datapath
//! defers any rule containing a domain predicate, so eBPF never matches names). Construction may
//! allocate; lookup does not.

use std::fmt;
use std::sync::Arc;

use daer_rule_ast::is_valid_domain_char;

use crate::error::RoutingError;

/// Longest key the lookup accepts, in bytes of reversed-label form.
///
/// A DNS name is at most 253 characters and reversal preserves length, so this is generous.
/// A longer input is refused rather than truncated: a truncated key could match the wrong
/// suffix, which is worse than a miss.
const MAX_KEY_LEN: usize = 512;

/// Most labels a lookup can walk.
const MAX_LABELS: usize = 128;

// `SuffixScope` has exactly one definition, in `daer-rule-ast`, so a producer and the runtime
// cannot disagree about what `.example.com` means (ADR-0023, ADR-0033).
pub use daer_rule_ast::SuffixScope;

/// Per-record flags: which predicates the pattern at this key satisfies.
mod flags {
    pub const FULL: u8 = 0x01;
    pub const SUFFIX_SELF_AND_SUB: u8 = 0x02;
    pub const SUFFIX_SUB_ONLY: u8 = 0x04;
}

/// One key in the table: where it lives in the arena, and what it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    offset: u32,
    len: u32,
    flags: u8,
}

/// Backing storage shared across [`DomainTable`] clones.
///
/// The table is immutable after construction and holds only the sorted record header array
/// and one contiguous UTF-8 arena — never a materialized `Vec<Box<str>>` of diagnostic
/// spellings (ADR-0032, ADR-0067).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainTableInner {
    /// Records in reversed-label sort order.
    records: Vec<Record>,
    /// Every reversed-label key, concatenated.
    arena: Vec<u8>,
    /// Total logical rules across `records` (each set flag bit counts as one rule).
    rule_count: usize,
}

/// A compiled, immutable, `Arc`-shared set of domain patterns.
///
/// Cloning is an `O(1)` atomic reference-count increment: a [`crate::DrbSet`] decoded once
/// into the provider pool is shared verbatim across routing match sets and configuration
/// generations without copying any keys (ADR-0067).
#[derive(Debug, Clone, Default)]
pub struct DomainTable {
    inner: Option<Arc<DomainTableInner>>,
}

impl PartialEq for DomainTable {
    fn eq(&self, other: &Self) -> bool {
        match (&self.inner, &other.inner) {
            (None, None) => true,
            (Some(left), Some(right)) => Arc::ptr_eq(left, right) || left == right,
            _ => false,
        }
    }
}

impl Eq for DomainTable {}

impl DomainTable {
    /// Compiles patterns written as the routing vocabulary.
    ///
    /// Each entry is `=name` (exact), `.name` (subdomains only), or a bare name read as a
    /// suffix — the same spelling the rule text reader uses.
    ///
    /// Rejected patterns are reported through `warnings` and not applied. A pattern the matcher
    /// cannot represent is a rule that would never fire, so it must be visible rather than
    /// silently dropped.
    pub fn compile(patterns: &[&str], warnings: &mut Vec<String>) -> Self {
        let mut accepted: Vec<(String, u8)> = Vec::with_capacity(patterns.len());

        for pattern in patterns {
            let text = pattern.trim();
            if text.is_empty() {
                warnings.push("domain matcher: skipped an empty pattern".to_owned());
                continue;
            }
            let (bare, flag) = if let Some(exact) = text.strip_prefix('=') {
                (exact.trim(), flags::FULL)
            } else if let Some(sub) = text.strip_prefix('.') {
                if sub.starts_with('.') {
                    warnings.push(format!(
                        "domain matcher: skipped invalid pattern \"{pattern}\" (multiple leading dots)"
                    ));
                    continue;
                }
                (sub.trim(), flags::SUFFIX_SUB_ONLY)
            } else {
                // A bare name is a suffix (ADR-0036). A retired `full:`/`suffix:`/`domain:` key
                // is refused by name so a migrated configuration is told where the spelling went,
                // and a `keyword:`/`regex:` key is refused because the routing path has no engine
                // for it (ADR-0031, ADR-0033).
                let (kind, value) = match text.split_once(':') {
                    Some((kind, value)) => (kind.trim(), value.trim()),
                    None => ("", text),
                };
                match kind {
                    "" => (value, flags::SUFFIX_SELF_AND_SUB),
                    "full" | "suffix" | "domain" | "root_domain" | "=" | "exact" => {
                        warnings.push(format!(
                            "domain matcher: skipped \"{pattern}\": the `{kind}:` spelling is \
                             retired (ADR-0036); write a bare name (suffix), `.name` (subdomains \
                             only), or `=name` (exact)"
                        ));
                        continue;
                    }
                    _ => {
                        warnings.push(format!(
                            "domain matcher: skipped \"{pattern}\": `{kind}:` is not a routing \
                             predicate (ADR-0031, ADR-0033 accepts bare/`.name`/`=name`); expand \
                             it into concrete patterns upstream"
                        ));
                        continue;
                    }
                }
            };

            let lowered = bare.to_ascii_lowercase();
            if let Some(bad) = lowered.chars().find(|ch| !is_valid_domain_char(*ch)) {
                warnings.push(format!(
                    "domain matcher: skipped invalid pattern \"{pattern}\" (unexpected character {bad:?})"
                ));
                continue;
            }
            accepted.push((lowered, flag));
        }

        Self::from_entries(accepted)
    }

    /// Builds directly from classified patterns. Used by the DRB compiler, which already knows
    /// each key's flags.
    pub(crate) fn from_classified(mut entries: Vec<(String, u8)>) -> Self {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Self::from_entries(entries)
    }

    fn from_entries(entries: Vec<(String, u8)>) -> Self {
        // 1. Group by reversed-label key, merging predicates that name the same key.
        let mut by_key: std::collections::BTreeMap<String, u8> = std::collections::BTreeMap::new();
        for (value, flag) in entries {
            if value.is_empty() {
                continue;
            }
            *by_key.entry(reverse_labels(&value)).or_insert(0) |= flag;
        }

        // 2. Drop every record that an enclosing self-and-subdomains suffix already answers.
        //
        // `BTreeMap` yields keys in sorted order, so "under a suffix" is "immediately after
        // it". Removing them shrinks the artifact and means the lookup never has to consider a
        // rule a broader rule already covers.
        let mut kept: Vec<(String, u8)> = Vec::with_capacity(by_key.len());
        let mut covering: Option<(String, bool)> = None;
        let mut arena_bytes = 0usize;
        for (key, flag) in by_key {
            if let Some((suffix_key, include_self)) = &covering
                && is_under(&key, suffix_key, *include_self)
            {
                continue;
            }
            covering = if flag & flags::SUFFIX_SELF_AND_SUB != 0 {
                Some((key.clone(), true))
            } else if flag & flags::SUFFIX_SUB_ONLY != 0 {
                // Covers strictly longer keys, but not the bare name.
                Some((key.clone(), false))
            } else {
                None
            };
            arena_bytes += key.len();
            kept.push((key, flag));
        }

        if kept.is_empty() {
            return Self::default();
        }

        // 3. Pack the keys into one arena, preserving sort order so front-coding applies.
        let mut records = Vec::with_capacity(kept.len());
        let mut arena = Vec::with_capacity(arena_bytes);
        let mut rule_count = 0usize;
        for (key, flag) in kept {
            let offset = arena.len() as u32;
            let len = key.len() as u32;
            arena.extend_from_slice(key.as_bytes());
            rule_count += flag_rule_count(flag);
            records.push(Record {
                offset,
                len,
                flags: flag,
            });
        }
        Self {
            inner: Some(Arc::new(DomainTableInner {
                records,
                arena,
                rule_count,
            })),
        }
    }

    fn key_of<'a>(inner: &'a DomainTableInner, record: &Record) -> &'a str {
        let start = record.offset as usize;
        let end = start + record.len as usize;
        std::str::from_utf8(&inner.arena[start..end]).expect("keys were UTF-8 when stored")
    }

    fn find<'a>(inner: &'a DomainTableInner, key: &str) -> Option<&'a Record> {
        inner
            .records
            .binary_search_by(|record| Self::key_of(inner, record).cmp(key))
            .ok()
            .map(|index| &inner.records[index])
    }

    /// How many keys the table holds after coverage pruning.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.as_ref().map_or(0, |inner| inner.records.len())
    }

    /// How many logical rules the table holds (a key carrying both `=` and suffix counts twice).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.inner.as_ref().map_or(0, |inner| inner.rule_count)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_none()
    }

    /// Lazily yields canonical CRS v3 spellings (`=name`, `name`, `.name`) for diagnostics.
    ///
    /// Callers that only display a sample (such as `daer route --why`) take the first few
    /// entries without materializing hundreds of thousands of strings at load time.
    pub fn iter_spellings(&self) -> impl Iterator<Item = String> + '_ {
        self.iter_rules().map(|(value, scope)| match scope {
            None => format!("={value}"),
            Some(scope) => format!("{}{value}", scope.marker()),
        })
    }

    /// Whether `domain` matches any pattern in this table.
    ///
    /// Allocation-free and bounded: at most one binary search per label plus one for the whole
    /// name.
    #[must_use]
    pub fn matches(&self, domain: &str) -> bool {
        let Some(inner) = self.inner.as_deref() else {
            return false;
        };
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed.len() > MAX_KEY_LEN {
            return false;
        }

        let mut buffer = [0u8; MAX_KEY_LEN];
        let mut length = 0usize;
        // Where each label starts in the reversed key, so every candidate suffix is a slice.
        let mut starts = [0usize; MAX_LABELS];
        let mut labels = 0usize;
        for label in trimmed.rsplit('.') {
            if label.is_empty() {
                return false;
            }
            if labels > 0 {
                if length >= MAX_KEY_LEN {
                    return false;
                }
                buffer[length] = b'.';
                length += 1;
            }
            if labels >= MAX_LABELS {
                return false;
            }
            starts[labels] = length;
            labels += 1;
            for byte in label.bytes() {
                if length >= MAX_KEY_LEN {
                    return false;
                }
                buffer[length] = byte.to_ascii_lowercase();
                length += 1;
            }
        }
        let key = std::str::from_utf8(&buffer[..length]).expect("ASCII lowercasing keeps UTF-8");

        // The whole name: a `full` or a self-and-subdomains rule on it.
        if let Some(record) = Self::find(inner, key)
            && record.flags & (flags::FULL | flags::SUFFIX_SELF_AND_SUB) != 0
        {
            return true;
        }

        // Every shorter prefix is a candidate suffix: the first `i` labels, for `i` in
        // `1..labels`. That ends one byte before label `i` starts (dropping its separator).
        for &start in &starts[1..labels] {
            if let Some(record) = Self::find(inner, &key[..start - 1])
                && record.flags & (flags::SUFFIX_SELF_AND_SUB | flags::SUFFIX_SUB_ONLY) != 0
            {
                return true;
            }
        }
        false
    }

    /// The rules this table holds, as `(value, scope)` pairs for a producer to re-emit.
    ///
    /// `full` and suffix are distinguished; a key that is both is yielded twice, because they
    /// are two predicates even though they share a key.
    pub fn iter_rules(&self) -> impl Iterator<Item = (String, Option<SuffixScope>)> + '_ {
        let inner = self.inner.as_deref();
        let records = inner.map_or(&[][..], |data| &data.records[..]);
        records.iter().flat_map(move |record| {
            let data = inner.expect("records are non-empty only when inner is Some");
            let key = Self::key_of(data, record);
            let mut scopes: [Option<Option<SuffixScope>>; 3] = [None; 3];
            let mut count = 0usize;
            if record.flags & flags::FULL != 0 {
                scopes[count] = Some(None);
                count += 1;
            }
            if record.flags & flags::SUFFIX_SELF_AND_SUB != 0 {
                scopes[count] = Some(Some(SuffixScope::SelfAndSubdomains));
                count += 1;
            }
            if record.flags & flags::SUFFIX_SUB_ONLY != 0 {
                scopes[count] = Some(Some(SuffixScope::SubdomainsOnly));
                count += 1;
            }
            (0..count).map(move |idx| {
                let scope = scopes[idx].expect("scope index is within count");
                (reverse_labels(key), scope)
            })
        })
    }

    /// Serializes into the DRB front-coded record stream.
    ///
    /// `shared` is the byte count this key shares with the previous one; because the records are
    /// sorted, that prefix is always the predecessor's.
    pub(crate) fn encode_records(&self) -> (Vec<u8>, u32) {
        let Some(inner) = self.inner.as_deref() else {
            return (Vec::new(), 0);
        };
        let mut out = Vec::new();
        let mut previous: &str = "";
        for record in &inner.records {
            let key = Self::key_of(inner, record);
            let shared = common_prefix_len(previous, key);
            let suffix = &key[shared..];
            out.push(record.flags);
            out.extend_from_slice(&(shared as u16).to_le_bytes());
            out.extend_from_slice(&(suffix.len() as u16).to_le_bytes());
            out.extend_from_slice(suffix.as_bytes());
            previous = key;
        }
        let count = inner.records.len() as u32;
        (out, count)
    }

    /// Rebuilds directly into one contiguous arena from the front-coded record stream.
    ///
    /// Every key's shared prefix is copied from the previous key already sitting in `arena`
    /// (`Vec::extend_from_within`), avoiding per-record heap allocations and eager diagnostic
    /// string materialization (ADR-0067).
    pub(crate) fn decode_records(bytes: &[u8], count: usize) -> Result<Self, crate::drb::DrbError> {
        use crate::drb::DrbError;

        if count == 0 {
            return Ok(Self::default());
        }

        // `count` comes from the artifact header and is untrusted: reserving it verbatim let a
        // four-byte header field request gigabytes before the loop below discovered the stream
        // was short. Every record has a five-byte header, so the stream bounds both capacities.
        let mut records = Vec::with_capacity(count.min(bytes.len() / 5 + 1));
        let mut arena: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut cur = bytes;
        let mut prev_start = 0usize;
        let mut prev_len = 0usize;
        let mut rule_count = 0usize;

        for _ in 0..count {
            if cur.len() < 5 {
                return Err(DrbError::Truncated {
                    field: "domain record header",
                    needed: 5,
                    available: cur.len(),
                });
            }
            let flag = cur[0];
            let shared = u16::from_le_bytes(cur[1..3].try_into().unwrap()) as usize;
            let suffix_len = u16::from_le_bytes(cur[3..5].try_into().unwrap()) as usize;
            cur = &cur[5..];
            if shared > prev_len || cur.len() < suffix_len {
                return Err(DrbError::Truncated {
                    field: "domain record body",
                    needed: shared + suffix_len,
                    available: prev_len + cur.len(),
                });
            }
            let suffix = &cur[..suffix_len];
            std::str::from_utf8(suffix).map_err(|_| DrbError::InvalidUtf8("domain label"))?;
            if shared > 0 {
                let prev = std::str::from_utf8(&arena[prev_start..prev_start + prev_len])
                    .expect("previous key in arena is valid UTF-8");
                if !prev.is_char_boundary(shared) {
                    return Err(DrbError::InvalidUtf8("domain label"));
                }
            }
            cur = &cur[suffix_len..];

            let start = arena.len();
            let offset = u32::try_from(start)
                .map_err(|_| DrbError::InvalidLayout("domain arena exceeds u32 offset"))?;
            let total_len = shared + suffix_len;
            let len = u32::try_from(total_len)
                .map_err(|_| DrbError::InvalidLayout("domain key exceeds u32 length"))?;
            if shared > 0 {
                arena.extend_from_within(prev_start..prev_start + shared);
            }
            arena.extend_from_slice(suffix);
            prev_start = start;
            prev_len = total_len;
            rule_count += flag_rule_count(flag);
            records.push(Record {
                offset,
                len,
                flags: flag,
            });
        }

        Ok(Self {
            inner: Some(Arc::new(DomainTableInner {
                records,
                arena,
                rule_count,
            })),
        })
    }
}

fn flag_rule_count(flag: u8) -> usize {
    (flag & (flags::FULL | flags::SUFFIX_SELF_AND_SUB | flags::SUFFIX_SUB_ONLY)).count_ones()
        as usize
}

/// Whether `key` is `suffix_key` or descends from it in reversed-label order.
fn is_under(key: &str, suffix_key: &str, include_self: bool) -> bool {
    if key == suffix_key {
        return include_self;
    }
    key.len() > suffix_key.len()
        && key.starts_with(suffix_key)
        && key.as_bytes()[suffix_key.len()] == b'.'
}

fn reverse_labels(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (idx, label) in key.rsplit('.').enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(label);
    }
    out
}

fn common_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

impl fmt::Display for DomainTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} domain pattern(s)", self.len())
    }
}

/// Validates that every pattern is representable, for a caller that wants errors instead of
/// warnings (the configuration path).
pub fn validate_patterns(patterns: &[&str]) -> Result<(), RoutingError> {
    let mut warnings = Vec::new();
    let table = DomainTable::compile(patterns, &mut warnings);
    if warnings.is_empty() {
        let _ = table;
        Ok(())
    } else {
        Err(RoutingError::new(warnings.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(values: &[&str]) -> DomainTable {
        let mut warnings = Vec::new();
        let table = DomainTable::compile(values, &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        table
    }

    #[test]
    fn full_and_suffix_answer_the_questions_a_rule_asks() {
        let t = table(&["example.com", "=api.other.com"]);
        assert!(t.matches("example.com"), "suffix includes the bare name");
        assert!(t.matches("www.example.com"));
        assert!(t.matches("a.b.example.com"));
        assert!(t.matches("api.other.com"));
        assert!(!t.matches("other.com"), "= is exact");
        assert!(!t.matches("abcexample.com"), "a label boundary is required");
        assert!(!t.matches("elsewhere.com"));
    }

    #[test]
    fn equals_prefix_compiles_as_exact_match() {
        let t = table(&["=exact.example.com"]);
        assert!(t.matches("exact.example.com"));
        assert!(!t.matches("sub.exact.example.com"));
        assert!(!t.matches("example.com"));
    }

    #[test]
    fn a_bare_name_is_a_suffix() {
        assert!(table(&["example.com"]).matches("x.example.com"));
    }

    #[test]
    fn a_leading_dot_narrows_to_subdomains_only() {
        let t = table(&[".corp.example"]);
        assert!(t.matches("a.corp.example"));
        assert!(
            !t.matches("corp.example"),
            "`.corp.example` excludes the bare name"
        );
    }

    #[test]
    fn a_broader_suffix_absorbs_the_patterns_under_it() {
        let t = table(&["example.com", "=a.example.com", "b.example.com"]);
        assert_eq!(t.len(), 1, "covered records must be pruned: {t:?}");
        assert!(t.matches("a.example.com"));
        assert!(t.matches("b.example.com"));
    }

    #[test]
    fn keyword_and_regex_and_retired_keys_are_refused_by_name() {
        let mut warnings = Vec::new();
        DomainTable::compile(
            &["keyword: ads", "regex: ^a.*z$", "suffix: example.com"],
            &mut warnings,
        );
        assert_eq!(warnings.len(), 3);
        assert!(
            warnings[0].contains("not a routing predicate"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("expand it"), "{warnings:?}");
        assert!(warnings[2].contains("retired"), "{warnings:?}");
        assert!(warnings[2].contains("ADR-0036"), "{warnings:?}");
    }

    #[test]
    fn invalid_characters_are_refused_with_the_offending_character() {
        let mut warnings = Vec::new();
        DomainTable::compile(&["bad domain"], &mut warnings);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains('\''), "{warnings:?}");
    }

    #[test]
    fn round_trips_through_the_encoded_record_stream() {
        let t = table(&["example.com", "=api.example.com", ".sub.other.org"]);
        let (bytes, count) = t.encode_records();
        let decoded = DomainTable::decode_records(&bytes, count as usize).expect("decodes");
        assert_eq!(decoded.len(), t.len());
        for name in [
            "example.com",
            "api.example.com",
            "x.sub.other.org",
            "nope.test",
        ] {
            assert_eq!(decoded.matches(name), t.matches(name), "{name}");
        }
    }

    #[test]
    fn a_key_that_prefixes_another_survives_front_coding() {
        let t = table(&["=a.com", "=ab.com", "=abc.com"]);
        let (bytes, count) = t.encode_records();
        let decoded = DomainTable::decode_records(&bytes, count as usize).expect("decodes");
        for name in ["a.com", "ab.com", "abc.com"] {
            assert!(decoded.matches(name), "{name} must survive front-coding");
        }
        assert!(!decoded.matches("abcd.com"));
    }

    #[test]
    fn iter_rules_reports_both_predicates_when_a_key_serves_both() {
        let t = table(&["=example.com", "example.com"]);
        let rules: Vec<_> = t.iter_rules().collect();
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert!(rules.contains(&("example.com".to_owned(), None)));
        assert!(rules.contains(&(
            "example.com".to_owned(),
            Some(SuffixScope::SelfAndSubdomains)
        )));
    }

    #[test]
    fn an_over_long_name_is_refused_rather_than_truncated() {
        let t = table(&["example.com"]);
        let long = format!("{}.example.com", "a".repeat(600));
        assert!(!t.matches(&long));
    }

    #[test]
    fn cloning_shares_backing_arena_and_empty_tables_are_canonical() {
        let t = table(&["example.com", "=api.example.com", ".sub.other.org"]);
        let cloned = t.clone();
        assert!(
            Arc::ptr_eq(
                t.inner.as_ref().expect("non-empty"),
                cloned.inner.as_ref().expect("non-empty")
            ),
            "cloning a DomainTable must be O(1) Arc sharing, never a deep copy"
        );
        assert_eq!(t, cloned);

        // Negative control: empty compile and empty decode both normalize to `Default`.
        let mut warnings = Vec::new();
        assert_eq!(
            DomainTable::compile(&[], &mut warnings),
            DomainTable::default()
        );
        assert_eq!(
            DomainTable::decode_records(&[], 0).expect("empty decode"),
            DomainTable::default()
        );
    }

    #[test]
    fn iter_spellings_and_rule_count_match_logical_rules() {
        let t = table(&["=example.com", "example.com", ".corp.test"]);
        assert_eq!(t.len(), 2, "two distinct keys");
        assert_eq!(t.rule_count(), 3, "three logical rules");
        let spellings: Vec<String> = t.iter_spellings().collect();
        assert_eq!(spellings.len(), t.rule_count());
        assert!(
            spellings.contains(&"=example.com".to_owned()),
            "{spellings:?}"
        );
        assert!(
            spellings.contains(&"example.com".to_owned()),
            "{spellings:?}"
        );
        assert!(
            spellings.contains(&".corp.test".to_owned()),
            "{spellings:?}"
        );
    }

    #[test]
    fn decode_rejects_shared_prefix_splitting_utf8_character() {
        // First key is valid multi-byte UTF-8 ("é", 2 bytes); second claims shared=1, which
        // splits the UTF-8 sequence. Must fail cleanly rather than corrupting the arena.
        let mut stream = Vec::new();
        let first = "é".as_bytes();
        stream.push(flags::FULL);
        stream.extend_from_slice(&0u16.to_le_bytes());
        stream.extend_from_slice(&(first.len() as u16).to_le_bytes());
        stream.extend_from_slice(first);

        stream.push(flags::FULL);
        stream.extend_from_slice(&1u16.to_le_bytes());
        stream.extend_from_slice(&1u16.to_le_bytes());
        stream.push(b'a');

        let err = DomainTable::decode_records(&stream, 2).expect_err("split UTF-8 must fail");
        assert!(matches!(err, crate::drb::DrbError::InvalidUtf8(_)), "{err}");
    }
}
