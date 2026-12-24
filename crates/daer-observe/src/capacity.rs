// SPDX-License-Identifier: AGPL-3.0-only

//! Occupancy of a bounded worker set. The owner reports its actual set length,
//! including tasks waiting to be reaped. This gauge never admits or rejects work.

use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub struct Workers<const LIMIT: usize> {
    current: AtomicUsize,
    peak: AtomicUsize,
    saturations: AtomicUsize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Occupancy {
    pub current: usize,
    pub peak: usize,
    pub limit: usize,
    /// Transitions to full. A pause can cover any number of requests.
    pub saturations: usize,
}

impl<const LIMIT: usize> Workers<LIMIT> {
    pub fn track(&self) -> Tracker<'_, LIMIT> {
        Tracker(self)
    }

    #[must_use]
    pub fn snapshot(&self) -> Occupancy {
        let current = self.current.load(Ordering::Relaxed);
        Occupancy {
            current,
            peak: self.peak.load(Ordering::Relaxed).max(current),
            limit: LIMIT,
            saturations: self.saturations.load(Ordering::Relaxed),
        }
    }
}

/// Scoped to one listener loop. Dropping the loop clears occupancy even on cancellation.
#[derive(Debug)]
pub struct Tracker<'a, const LIMIT: usize>(&'a Workers<LIMIT>);

impl<const LIMIT: usize> Tracker<'_, LIMIT> {
    /// Returns true once on entering saturation.
    pub fn observe(&self, len: usize) -> bool {
        debug_assert!(len <= LIMIT);
        let previous = self.0.current.swap(len, Ordering::Relaxed);
        if len > previous {
            self.0.peak.fetch_max(len, Ordering::Relaxed);
        }
        if len == LIMIT && previous < LIMIT {
            self.0.saturations.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }
}

impl<const LIMIT: usize> Drop for Tracker<'_, LIMIT> {
    fn drop(&mut self) {
        self.0.current.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_full_intervals_count_and_cancellation_preserves_peak() {
        let workers = Workers::<2>::default();
        let tracker = workers.track();
        assert!(!tracker.observe(1));
        assert!(tracker.observe(2));
        assert!(!tracker.observe(2));
        assert!(!tracker.observe(1));
        assert!(tracker.observe(2));
        drop(tracker);
        assert_eq!(
            workers.snapshot(),
            Occupancy {
                current: 0,
                limit: 2,
                peak: 2,
                saturations: 2
            }
        );
    }
}
