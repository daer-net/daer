// SPDX-License-Identifier: AGPL-3.0-only

//! Catalog counters and per-group log budgets. Only catalog strings allocate state.
//! No lock is held across field formatting or subscriber callbacks.

use crate::EventCode;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const BURST: usize = 16;

#[derive(Default)]
struct Window {
    start: Option<Instant>,
    used: usize,
}

impl Window {
    fn admit(&mut self, now: Instant) -> bool {
        if self
            .start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.start = Some(now);
            self.used = 0;
        }
        if self.used >= BURST {
            return false;
        }
        self.used += 1;
        true
    }
}

#[derive(Default)]
struct Group {
    window: Mutex<Window>,
    suppressed: AtomicU64,
}

static COUNTERS: LazyLock<BTreeMap<&'static str, AtomicU64>> = LazyLock::new(|| {
    EventCode::ALL
        .iter()
        .filter_map(|code| code.counter())
        .map(|name| (name, AtomicU64::default()))
        .collect()
});
static GROUPS: LazyLock<BTreeMap<&'static str, Group>> = LazyLock::new(|| {
    EventCode::ALL
        .iter()
        .filter_map(|code| code.rate_limit())
        .map(|name| (name, Group::default()))
        .collect()
});

/// Count an occurrence independently of filtering or sampling.
pub fn record(code: EventCode) {
    if let Some(name) = code.counter() {
        COUNTERS[name].fetch_add(1, Ordering::Relaxed);
    }
}

/// Common event macro entry point. Unmetered events never consult the clock.
#[doc(hidden)]
pub fn record_and_admit(code: EventCode) -> bool {
    record(code);
    let Some(name) = code.rate_limit() else {
        return true;
    };
    let group = &GROUPS[name];
    let allowed = group
        .window
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .admit(Instant::now());
    if !allowed {
        group.suppressed.fetch_add(1, Ordering::Relaxed);
    }
    allowed
}

fn nonzero(name: &str, count: &AtomicU64) -> Option<(String, u64)> {
    let value = count.load(Ordering::Relaxed);
    (value > 0).then(|| (name.to_owned(), value))
}

/// Exact totals by catalog counter including suppressed occurrences.
#[must_use]
pub fn snapshot() -> BTreeMap<String, u64> {
    COUNTERS
        .iter()
        .filter_map(|(name, count)| nonzero(name, count))
        .collect()
}

/// Suppressed log records by rate group since process start.
#[must_use]
pub fn suppressed() -> BTreeMap<String, u64> {
    GROUPS
        .iter()
        .filter_map(|(name, group)| nonzero(name, &group.suppressed))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_event_increments_its_catalog_counter() {
        let name = EventCode::FlowDialFailed
            .counter()
            .expect("the catalog gives this event a counter");
        let before = snapshot().get(name).copied().unwrap_or(0);
        record(EventCode::FlowDialFailed);
        let after = snapshot().get(name).copied().unwrap_or(0);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn the_event_macro_increments_the_catalog_counter() {
        // A different event from the direct-record test: the counter map is process-wide, and
        // tests run in parallel. Sharing one code would make this test observe the other's
        // increment and fail for a reason unrelated to the macro.
        let name = EventCode::FlowRelayFailed
            .counter()
            .expect("the catalog gives this event a counter");
        let before = snapshot().get(name).copied().unwrap_or(0);
        crate::warn!(
            EventCode::FlowRelayFailed,
            flow_id = %crate::FlowId::new(1),
            "macro counter test"
        );
        let after = snapshot().get(name).copied().unwrap_or(0);
        assert_eq!(after, before + 1);
    }

    #[test]
    fn a_debug_event_without_a_counter_is_a_no_op() {
        assert!(EventCode::FlowAccepted.counter().is_none());
        record(EventCode::FlowAccepted);
        assert!(!snapshot().contains_key(""));
    }
}

#[cfg(test)]
mod sampling_tests {
    use super::*;

    #[test]
    fn budget_recovers_at_the_boundary() {
        let start = Instant::now();
        let mut window = Window::default();
        for _ in 0..BURST {
            assert!(window.admit(start));
        }
        assert!(!window.admit(start + Duration::from_millis(999)));
        assert!(window.admit(start + Duration::from_secs(1)));
    }

    #[test]
    fn a_burst_is_counted_in_full_and_does_not_silence_other_groups() {
        let code = EventCode::DatagramWorkersFull;
        for _ in 0..BURST + 3 {
            crate::warn!(EventCode::DatagramWorkersFull,flow_id=%crate::FlowId::new(1),limit=256,"datagram worker limit reached");
        }
        assert_eq!(snapshot()[code.counter().unwrap()], BURST as u64 + 3);
        assert_eq!(suppressed()[code.rate_limit().unwrap()], 3);
        assert!(record_and_admit(EventCode::FlowCapacityReached));
        assert!(record_and_admit(EventCode::FlowAccepted));
    }
}
