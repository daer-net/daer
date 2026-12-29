// SPDX-License-Identifier: AGPL-3.0-only

//! What a dial measured, and where it goes.
//!
//! # Why this exists
//!
//! `netune` records every transport step as an event and derives timings from them as pure
//! functions (netune ADR-0001). A dial that nobody observes used to allocate a throwaway
//! event ring and then drop it, so the observability was paid for and discarded.
//!
//! This module is the consumer side: a [`DialObserver`] is what a dial reports to, and
//! [`ObservedDialer`] is the seam where a caller installs one. When an observer is present
//! the dial gets one [`TraceCollector`] with a [`DialObserverSink`] attached; netune's
//! DNS/TCP/TLS marks stream into the observer and the final log is derived through netune's
//! own `derive`. When nobody is listening, the dial uses `TraceCollector::disabled()`: no
//! event is recorded, no sink is installed, and no ring is filled (netune ADR-0017, ADR-0018).
//!
//! What this cannot see is a proxy protocol's own framing after netune's transport returns:
//! that work is daer's and is not part of netune's trace vocabulary. The phases that *are*
//! recorded are reported as phases; no wall-clock span is relabelled as a handshake.

use std::sync::Arc;

pub use netune_trace::TraceSink;
use netune_trace::{DerivedTimings, Event, EventKind, RequestTrace, TraceCollector, derive};

/// Where a dial's measurement goes.
///
/// One method per fact, deliberately: an observer that could also *block* the dial would be a
/// policy decision hidden in instrumentation.
pub trait DialObserver: Send + Sync + std::fmt::Debug {
    /// Receives one event of a dial, as it is recorded.
    ///
    /// Transports installing a [`TraceSink`] via [`DialObserverSink`] call this per event;
    /// the default implementation is a no-op and [`Self::finished`] reports the summary once
    /// the dial is complete.
    fn observe(&self, dial: &DialId, event: Event) {
        let _ = (dial, event);
    }

    /// Receives the derived timings once the dial attempt is over.
    ///
    /// Called exactly once per dial, with `None` when the attempt failed before any timing
    /// could be derived. A failed dial still calls it: "the handshake took 3 s and then
    /// failed" is the fact that explains a timeout, and dropping it is how a health check
    /// ends up with no reason.
    fn finished(&self, dial: &DialId, timings: Option<&DerivedTimings>);
}

/// Which dial an event belongs to.
///
/// The node's tag and the destination, so an observer can attribute a measurement without
/// holding a reference to the dialer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialId {
    /// The flow/session this dial belongs to.
    pub flow_id: daer_observe::FlowId,
    /// The node's tag (`direct` for a direct dial).
    pub node: Arc<str>,
    /// The authority the dial targeted.
    pub authority: Arc<str>,
}

impl DialId {
    /// Builds an id from the flow, node tag and dialed authority.
    pub fn new(
        flow_id: daer_observe::FlowId,
        node: impl Into<Arc<str>>,
        authority: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            flow_id,
            node: node.into(),
            authority: authority.into(),
        }
    }
}

impl std::fmt::Display for DialId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}→{}", self.flow_id, self.node, self.authority)
    }
}

/// A [`TraceSink`] adapter that bridges netune's streaming event trace to a [`DialObserver`].
#[derive(Debug, Clone)]
pub struct DialObserverSink {
    dial: DialId,
    observer: Arc<dyn DialObserver>,
}

impl DialObserverSink {
    /// Creates a sink forwarding events to `observer` under `dial`.
    #[must_use]
    pub fn new(dial: DialId, observer: Arc<dyn DialObserver>) -> Self {
        Self { dial, observer }
    }

    /// The dial identity associated with this sink.
    #[must_use]
    pub fn dial(&self) -> &DialId {
        &self.dial
    }
}

impl TraceSink for DialObserverSink {
    fn event(&self, _meta: &netune_trace::TraceMeta, event: Event) -> netune_trace::Flow {
        self.observer.observe(&self.dial, event);
        // The observer never rejects an event: dropping one would make the trace window
        // silently narrower than the collector's ring, which is the opposite of what a
        // consumer of the stream is promised.
        netune_trace::Flow::Continue
    }
}

/// A [`DialObserver`] that logs one line per dial and keeps nothing.
///
/// The default the daemon installs: it makes the recorded phases visible in the journal
/// without adding a metrics pipeline, and it is the thing that answers "why is this node
/// slow" when the transport already derived the answer.
#[derive(Debug, Default)]
pub struct LogObserver;

impl DialObserver for LogObserver {
    fn finished(&self, dial: &DialId, timings: Option<&DerivedTimings>) {
        let Some(timings) = timings else {
            daer_observe::debug!(
                daer_observe::EventCode::FlowDialFinishedWithoutTimings,
                flow_id = %dial.flow_id,
                dial = %dial,
                node = %dial.node,
                authority = %dial.authority,
                "dial finished without timings"
            );
            return;
        };
        // A `Reading` is reported as its value or as why there is none: a fabricated zero
        // would make a reused connection look instantaneous rather than not-applicable.
        daer_observe::debug!(daer_observe::EventCode::FlowDialFinished,
            flow_id = %dial.flow_id,
            dial = %dial,
            node = %dial.node,
            authority = %dial.authority,
            dns_us = ?timings.dns_us.value(),
            tcp_us = ?timings.tcp_us.value(),
            tls_us = ?timings.tls_us.value(),
            rtt_us = ?timings.rtt_us.value(),
            "dial finished"
        );
    }
}

/// The observer a dial should install, if any.
///
/// `None` means "record nothing", which is the right default for a flow whose measurement
/// nobody asked for: the per-flow path installs an observer only when a consumer (the health
/// scheduler, a diagnostic) is listening.
pub type ObserverSlot = Option<Arc<dyn DialObserver>>;

/// A dialer paired with the observer its dials should report to.
///
/// # Why a wrapper and not a field on every transport
///
/// Every protocol's dial funnels through `NodeDialer::connect`, and threading an observer
/// through that enum would touch seven variants and every constructor. This wrapper sits where
/// a *caller* holds a dialer — the router's node selection — so the measurement is installed at
/// the seam that already exists. The transports stay unaware that anyone is watching, which is
/// also what keeps a transport testable without an observer.
#[derive(Clone)]
pub struct ObservedDialer {
    dialer: Arc<crate::node_dialer::NodeDialer>,
    observer: ObserverSlot,
    flow_id: daer_observe::FlowId,
    generation: Arc<str>,
    tag: Arc<str>,
}

impl std::fmt::Debug for ObservedDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservedDialer")
            .field("generation", &self.generation)
            .field("tag", &self.tag)
            .field("observed", &self.observer.is_some())
            .finish_non_exhaustive()
    }
}

impl ObservedDialer {
    /// Wraps `dialer`, reporting its dials to `observer` under `tag`.
    #[must_use]
    pub fn new(
        dialer: Arc<crate::node_dialer::NodeDialer>,
        observer: ObserverSlot,
        flow_id: daer_observe::FlowId,
        generation: impl Into<Arc<str>>,
        tag: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            dialer,
            observer,
            flow_id,
            generation: generation.into(),
            tag: tag.into(),
        }
    }

    /// Opens a connection, reporting the attempt to the observer when there is one.
    ///
    /// The collector is installed before the dial, not read after it: netune emits the
    /// `DnsStart`/`TcpStart`/`TlsStart` marks into it as they happen, so the observer sees the
    /// stream and the final derivation is over the exact events that produced the connection.
    /// A dial with no observer uses the disabled collector, so its ring stays empty.
    pub async fn connect(
        &self,
        authority: &str,
    ) -> Result<crate::Established, crate::error::OutboundError> {
        let dial = self.observer.as_ref().map(|_| {
            DialId::new(
                self.flow_id,
                self.dialer.label().to_owned(),
                authority.to_owned(),
            )
        });
        let collector = match (&self.observer, &dial) {
            (Some(observer), Some(dial)) => {
                let sink = DialObserverSink::new(dial.clone(), Arc::clone(observer));
                TraceCollector::start(64).with_sink(Arc::new(sink))
            }
            _ => TraceCollector::disabled(),
        };

        let started = std::time::Instant::now();
        let result = self
            .dialer
            .connect_with_collector(authority, &collector)
            .await;

        if let Err(error) = &result {
            // One failure event per dial, at the layer that knows the stage and stable code.
            // The relay's generic "no outbound leg" line stays at debug; this is the warn.
            let failure = daer_observe::DialFailure::from(error.clone());
            daer_observe::warn!(
                daer_observe::EventCode::FlowDialFailed,
                flow_id = %self.flow_id,
                generation = %self.generation,
                destination = %authority,
                election = %self.tag,
                node = %self.dialer.label(),
                stage = %failure.stage,
                error_code = %failure.code,
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                detail = %failure.detail,
                "flow dial failed"
            );
        }

        if let (Some(observer), Some(dial)) = (&self.observer, dial) {
            finish_dial(observer.as_ref(), &dial, &collector);
        }
        result
    }
}

fn finish_dial(observer: &dyn DialObserver, dial: &DialId, collector: &TraceCollector) {
    let snapshot = collector.snapshot(netune_trace::Fidelity::l0());
    let trace = RequestTrace::new(snapshot.meta, dial.authority.as_ref(), snapshot.log)
        .with_fidelity(snapshot.fidelity)
        .with_diagnostics(snapshot.diagnostics);
    let timings = trace_timings(&trace);
    observer.finished(dial, timings.as_ref());
}

/// A bounded log can evict Dispatch. Without that origin there is no dial span.
fn trace_timings(trace: &RequestTrace) -> Option<DerivedTimings> {
    trace.log.first_of(EventKind::Dispatch)?;
    Some(derive(trace))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An observer that keeps what it was given.
    #[derive(Debug, Default)]
    struct Collector(std::sync::Mutex<Vec<(DialId, Option<DerivedTimings>)>>);

    impl DialObserver for Collector {
        fn finished(&self, dial: &DialId, timings: Option<&DerivedTimings>) {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((dial.clone(), timings.copied()));
        }
    }

    #[test]
    fn an_evicted_dispatch_cannot_turn_elapsed_time_into_a_tcp_measurement() {
        let collector = TraceCollector::start(1);
        collector.mark(EventKind::TcpStart, 0, 0);
        assert!(collector.log().first_of(EventKind::TcpStart).is_some());
        let observer = Collector::default();
        let dial = DialId::new(daer_observe::FlowId::new(1), "n1", "example.com:443");
        finish_dial(&observer, &dial, &collector);
        let recorded = observer.0.lock().expect("recorded dial");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, dial);
        assert!(recorded[0].1.is_none());
    }

    #[test]
    fn recorded_phases_are_derived_without_inventing_the_absent_ones() {
        // Positive control: the marks that were recorded become measured phases.
        let mut log = netune_trace::EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        log.push_at(1_000, EventKind::DnsStart, 0, 0);
        log.push_at(3_000, EventKind::DnsEnd, 0, 0);
        log.push_at(3_000, EventKind::TcpStart, 0, 0);
        log.push_at(8_000, EventKind::TcpEnd, 0, 0);
        let timings = trace_timings(&RequestTrace::new(
            netune_trace::TraceMeta::egress(),
            "example.com:443",
            log,
        ))
        .expect("dispatch recorded");

        assert_eq!(timings.dns_us.value(), Some(2));
        assert_eq!(timings.tcp_us.value(), Some(5));

        // Negative control: no TLS marks means the TLS phase is absent, not 0 µs. A
        // synthetic zero would make a TLS dial look free and a non-TLS dial look measured.
        assert_eq!(timings.tls_us.value(), None);
    }

    #[test]
    fn a_failed_dial_reports_completed_phases_once() {
        let collector = TraceCollector::start(8);
        collector.mark(EventKind::DnsStart, 0, 0);
        collector.mark(EventKind::DnsEnd, 0, 0);
        collector.mark(EventKind::TcpStart, 0, 0);
        let observer = Collector::default();
        let dial = DialId::new(daer_observe::FlowId::new(1), "n1", "example.com:443");
        finish_dial(&observer, &dial, &collector);
        let recorded = observer.0.lock().expect("recorded dial");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, dial);
        let timings = recorded[0].1.expect("recorded DNS");
        assert!(timings.dns_us.value().is_some());
        assert!(timings.tcp_us.value().is_none());
    }

    #[test]
    fn a_missing_observer_is_a_none_not_a_flag() {
        // The type is what makes "nobody is listening" a single value rather than a boolean
        // every call site has to check consistently.
        let slot: ObserverSlot = None;
        assert!(slot.is_none());
    }

    #[test]
    fn a_dial_observer_sink_forwards_events_to_observer() {
        #[derive(Debug, Default)]
        struct EventRecorder(std::sync::Mutex<Vec<(DialId, Event)>>);

        impl DialObserver for EventRecorder {
            fn observe(&self, dial: &DialId, event: Event) {
                self.0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((dial.clone(), event));
            }

            fn finished(&self, _dial: &DialId, _timings: Option<&DerivedTimings>) {}
        }

        let recorder = Arc::new(EventRecorder::default());
        let dial = DialId::new(
            daer_observe::FlowId::new(2),
            "node-test",
            "api.example.com:443",
        );
        let sink =
            DialObserverSink::new(dial.clone(), Arc::clone(&recorder) as Arc<dyn DialObserver>);
        assert_eq!(sink.dial(), &dial);

        let event = Event {
            at_ns: 1234,
            stream: 0,
            kind: netune_trace::EventKind::TcpStart,
            a: 0,
            b: 0,
        };
        sink.event(&netune_trace::TraceMeta::egress(), event);

        let observed = recorder.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].0, dial);
        assert_eq!(observed[0].1.at_ns, 1234);
    }

    #[test]
    fn finish_dial_finalizes_attached_trace_sink_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingSink(AtomicUsize);

        impl TraceSink for CountingSink {
            fn event(&self, _meta: &netune_trace::TraceMeta, _event: Event) -> netune_trace::Flow {
                netune_trace::Flow::Continue
            }

            fn trace_finished(
                &self,
                _meta: &netune_trace::TraceMeta,
                _summary: &netune_trace::TraceSummary,
            ) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let sink = Arc::new(CountingSink(AtomicUsize::new(0)));
        let collector = TraceCollector::start(8).with_sink(Arc::clone(&sink) as Arc<dyn TraceSink>);
        collector.mark(EventKind::TcpStart, 0, 0);
        collector.mark(EventKind::TcpEnd, 0, 0);

        let observer = Collector::default();
        let dial = DialId::new(daer_observe::FlowId::new(3), "n1", "example.com:443");
        finish_dial(&observer, &dial, &collector);

        assert_eq!(
            sink.0.load(Ordering::Relaxed),
            1,
            "finish_dial must finalize the collector so trace_finished is delivered"
        );
        // Calling finish again is idempotent: trace_finished must not fire a second time.
        collector.finish();
        assert_eq!(sink.0.load(Ordering::Relaxed), 1);
    }
}
