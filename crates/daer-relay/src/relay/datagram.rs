// SPDX-License-Identifier: AGPL-3.0-only

//! The datagram half of the data path: one relay socket, one session per peer.
//!
//! # Why this is not `splice`
//!
//! TCP's [`crate::relay::splice`] hands two streams to `copy_bidirectional` and is
//! done. Datagrams have no connection to splice: a transparent UDP ingress receives
//! datagrams from unrelated peers on **one** socket, and each peer needs its own
//! outbound session. So this module owns a table instead: the first datagram from a
//! peer creates a session (after the routing decision), later datagrams from that peer
//! ride it, and every reply is written back to the ingress socket addressed to that
//! peer.
//!
//! # The direction that is easy to get wrong
//!
//! A UDP proxy must remember **where a reply goes**. The outbound session knows only
//! "send" and "receive", and the ingress socket is shared by every peer. That is why a
//! [`Peer`] carries its address and why the reply pump writes through the ingress
//! socket to that address instead of answering "the source of the last datagram" —
//! the latter is correct only until two peers are active at once, at which point it
//! silently crosses streams.
//!
//! # Bounded by design
//!
//! An open relay socket is reachable by anyone who can send it a packet, so every
//! table has a ceiling:
//!
//! * [`RelayOptions::max_sessions`] caps concurrent peers.
//! * [`RelayOptions::max_datagram_size`] caps the read buffer.
//! * [`RelayOptions::idle_timeout`] reaps a peer that stops sending, which keeps a
//!   long-lived relay socket from accumulating the whole internet.
//!
//! A datagram that arrives when the table is full is dropped. That is the correct
//! answer for UDP: there is no back-pressure to apply, and blocking the socket would
//! penalise the peers already being served.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use netune::{DatagramConnector, DatagramTransport};
use netune_trace::TraceCollector;
use tokio::sync::Mutex;

use crate::error::{DialFailure, RelayError};
use crate::inbound::FlowFacts;
use crate::inbound::udp::DatagramIngress;

/// Limits for one datagram relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayOptions {
    /// Concurrent peers allowed on one ingress socket.
    pub max_sessions: usize,
    /// Upper bound on a single datagram's payload.
    pub max_datagram_size: usize,
    /// How long a peer may stay silent before its session is reaped.
    pub idle_timeout: Duration,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            max_sessions: 1024,
            // The IPv4 maximum (65 507 = 65 535 − 20 − 8). A smaller value is a
            // deliberate trade of large-datagram support for a smaller read buffer.
            max_datagram_size: 65_507,
            idle_timeout: Duration::from_secs(120),
        }
    }
}

impl RelayOptions {
    /// Options with a different session ceiling.
    #[must_use]
    pub const fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.max_sessions = max_sessions;
        self
    }

    /// Options with a different idle timeout.
    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }
}

type PeerTable = Mutex<HashMap<SessionKey, Arc<Peer>>>;

/// What a datagram relay did.
///
/// Shared with the caller rather than returned, because the relay runs until its
/// ingress is closed and its counters must be readable while it is still live.
#[derive(Default)]
pub struct DatagramStats {
    to_upstream: AtomicU64,
    to_client: AtomicU64,
    active_sessions: AtomicU64,
    peak_sessions: AtomicU64,
    session_limit: std::sync::OnceLock<usize>,
    workers: daer_observe::capacity::Workers<MAX_PENDING_DATAGRAMS>,
    workers_full: AtomicU64,
    sessions_full: AtomicU64,
    dropped_policy: AtomicU64,
    reject_submitted: AtomicU64,
    reject_suppressed: AtomicU64,
    reject_failed: AtomicU64,
    dropped_failed: AtomicU64,
    sessions_opened: AtomicU64,
    /// Weak reference to the live peer session table so control operations can cleanly
    /// evict sessions by `FlowId` without coupling the relay to routing concepts.
    peers: std::sync::Mutex<std::sync::Weak<PeerTable>>,
}

impl std::fmt::Debug for DatagramStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramStats")
            .field("active_sessions", &self.active_sessions)
            .field("sessions_opened", &self.sessions_opened)
            .finish_non_exhaustive()
    }
}

impl DatagramStats {
    /// Cleanly evicts one active UDP session by `flow_id`, aborting its reply pump.
    pub async fn close_session(&self, flow_id: daer_observe::FlowId) -> bool {
        self.close_sessions(&[flow_id]).await > 0
    }

    /// Cleanly evicts every active UDP session matching `flow_ids`.
    pub async fn close_sessions(&self, flow_ids: &[daer_observe::FlowId]) -> usize {
        if flow_ids.is_empty() {
            return 0;
        }
        let table = self
            .peers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upgrade();
        let Some(table) = table else {
            return 0;
        };
        let removed: Vec<Arc<Peer>> = {
            let mut guard = table.lock().await;
            let keys: Vec<SessionKey> = guard
                .iter()
                .filter(|(_, peer)| flow_ids.contains(&peer.flow_id))
                .map(|(key, _)| *key)
                .collect();
            keys.into_iter()
                .filter_map(|key| guard.remove(&key))
                .collect()
        };
        let count = removed.len();
        // Drop removed peers outside the table mutex so reply-pump aborts and transport
        // drop guards never contend with the receive loop.
        drop(removed);
        count
    }
    /// Worker slots include local replies and sends, independent of session count.
    #[must_use]
    pub fn workers(&self) -> daer_observe::capacity::Occupancy {
        self.workers.snapshot()
    }

    /// The configured ceiling once the receive loop has started.
    #[must_use]
    pub fn session_limit(&self) -> Option<usize> {
        self.session_limit.get().copied()
    }

    /// Payload bytes read from clients.
    #[must_use]
    pub fn to_upstream(&self) -> u64 {
        self.to_upstream.load(Ordering::Relaxed)
    }

    /// Payload bytes written back to clients.
    #[must_use]
    pub fn to_client(&self) -> u64 {
        self.to_client.load(Ordering::Relaxed)
    }

    /// Sessions successfully opened.
    #[must_use]
    pub fn sessions_opened(&self) -> u64 {
        self.sessions_opened.load(Ordering::Relaxed)
    }

    /// A consistent-enough point-in-time snapshot.
    #[must_use]
    pub fn snapshot(&self) -> DatagramSnapshot {
        let sessions_full = self.sessions_full.load(Ordering::Relaxed);
        let workers_full = self.workers_full.load(Ordering::Relaxed);
        DatagramSnapshot {
            to_upstream: self.to_upstream.load(Ordering::Relaxed),
            to_client: self.to_client.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            peak_sessions: self.peak_sessions.load(Ordering::Relaxed),
            workers_full,
            sessions_full,
            dropped_full: sessions_full.saturating_add(workers_full),
            dropped_policy: self.dropped_policy.load(Ordering::Relaxed),
            reject_submitted: self.reject_submitted.load(Ordering::Relaxed),
            reject_suppressed: self.reject_suppressed.load(Ordering::Relaxed),
            reject_failed: self.reject_failed.load(Ordering::Relaxed),
            dropped_failed: self.dropped_failed.load(Ordering::Relaxed),
            sessions_opened: self.sessions_opened.load(Ordering::Relaxed),
        }
    }
}

/// A point-in-time view of a relay's counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DatagramSnapshot {
    /// Payload bytes read from clients.
    pub to_upstream: u64,
    /// Payload bytes written back to clients.
    pub to_client: u64,
    /// Live UDP peers including peers being released.
    pub active_sessions: u64,
    /// High-water mark of live UDP peers.
    pub peak_sessions: u64,
    /// Subset of dropped_full rejected before session lookup.
    pub workers_full: u64,
    /// Subset of dropped_full rejected by the session table.
    pub sessions_full: u64,
    /// Datagrams dropped because the worker or session limit was reached.
    pub dropped_full: u64,
    /// Intentional drops, including suppressed retransmissions.
    pub dropped_policy: u64,
    /// Port-unreachable messages accepted by the host socket.
    pub reject_submitted: u64,
    /// First denials without packet evidence or rate budget.
    pub reject_suppressed: u64,
    /// Errors submitting port-unreachable messages.
    pub reject_failed: u64,
    /// Datagrams dropped because opening their session failed.
    pub dropped_failed: u64,
    /// Sessions successfully opened.
    pub sessions_opened: u64,
}

/// Everything the datagram half of the service needs, bundled.
///
/// Named rather than passed as a tuple: the four pieces are a unit (a socket with a
/// router and its limits, sharing one counter set), and a signature that spells them out
/// inline makes every call site look like it is passing unrelated arguments.
#[derive(Clone)]
pub struct DatagramService {
    /// The transparent ingress socket.
    pub ingress: Arc<dyn DatagramIngress>,
    /// The routing generations this relay serves, re-read per session.
    pub router: Arc<dyn DatagramRouter>,
    /// Its limits.
    pub options: RelayOptions,
    /// Its counters, shared with whoever reports them.
    pub stats: Arc<DatagramStats>,
}

impl std::fmt::Debug for DatagramService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramService")
            .field("ingress", &self.ingress)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// The decision plane owns retry semantics. Diagnostics only describe the failure.
#[derive(Debug)]
pub enum DatagramFailure {
    /// Retry the next packet immediately.
    Transient(DialFailure),
    /// Suppress repeated attempts on the same flow for a bounded interval.
    Persistent(DialFailure),
}

/// The boxed future a [`DatagramRouter`] returns when deciding how to handle a datagram.
///
/// A named alias rather than the spelled-out `Pin<Box<dyn Future...>>`: the same type
/// appears in the trait, in two implementations, and in the relay, and clippy is right that
/// repeating it makes the signatures unreadable.
pub type OpenDatagram<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<DatagramAction, DatagramFailure>> + Send + 'a>,
>;

/// An asynchronous in-process reply for a single datagram (e.g. transparent `:53` DNS).
pub type ReplyFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send + 'static>>;

/// What the datagram relay should do for a datagram that has no live session.
pub enum DatagramAction {
    /// Open a stateful outbound session and forward datagrams through it.
    Session(DatagramLeg),
    /// Answer this single datagram asynchronously in-process without consuming a session
    /// table slot or spawning a long-lived reply pump.
    Reply(ReplyFuture),
    /// Silently discard this flow and suppress retransmissions for a bounded interval.
    Drop,
    /// Request one bounded port-unreachable response when packet evidence is available.
    Reject,
}

impl std::fmt::Debug for DatagramAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(leg) => f.debug_tuple("Session").field(leg).finish(),
            Self::Reply(_) => f.write_str("Reply(..)"),
            Self::Drop => f.write_str("Drop"),
            Self::Reject => f.write_str("Reject"),
        }
    }
}

/// Everything the relay needs to carry one datagram flow: where to dial, and through what.
///
/// The two come back together because they are answers to **one** routing decision. Asking
/// the decider twice (`dial_target(...)` and then `open_datagram(...)`) let the two answers
/// disagree — with a reload in between they can be evaluated against different generations,
/// and the flow is then dialed to a target the rule that opened the leg never chose.
#[derive(Clone)]
pub struct DatagramLeg {
    /// The authority to dial, which is the domain when one is known and the literal
    /// address otherwise.
    pub target: String,
    /// The outbound session the leg opens.
    pub connector: Arc<dyn DatagramConnector>,
}

impl std::fmt::Debug for DatagramLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramLeg")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// The routing decision a datagram relay needs, one session at a time.
///
/// # Why this is a trait and not a concrete router
///
/// TCP re-reads the generation per flow (`RouterForGeneration` in `daemon.rs`), and the
/// datagram half used to capture one router at startup. A reload then changed nothing for
/// UDP: new datagram flows kept being routed by the rules the process booted with, silently
/// and indefinitely. A trait is what lets the relay ask for the *current* generation per
/// session while a test can still hand it a fixed one.
///
/// # Why nothing here names a verdict or a router type
///
/// This crate owns the accept, the relay and the session table; it does not own routing
/// policy. A `Verdict` parameter would drag the control plane's rule vocabulary into the
/// stable data path, and every new selection concept would then be a change here. The only
/// things the relay genuinely needs are the flow facts, the first payload, and a connector.
///
/// Name acquisition is deliberately not here. Fake-IP, DNS snooping and payload sniffing
/// are one policy, and that policy is evaluated once in `daer-control` for both TCP and
/// UDP. Handing the relay a `domain: Option<&str>` made the transport participate in the
/// decision and duplicated the TCP path.
pub trait DatagramRouter: Send + Sync + std::fmt::Debug {
    /// Opaque generation and revision. Fixed routers keep the default.
    fn refusal_epoch(&self) -> (u64, u64) {
        (0, 0)
    }

    /// Resolves the flow and opens its outbound leg from the first datagram payload.
    fn open_datagram<'a>(&'a self, facts: FlowFacts, initial_payload: &'a [u8])
    -> OpenDatagram<'a>;
}

/// One peer's established outbound session, identified by both endpoints.
///
/// # Why the key is a pair and not just the client address
///
/// A UDP socket is not a connection. One client socket (one `ip:port`) legitimately sends to
/// many destinations at once — an unconnected resolver rotating upstreams, STUN plus the
/// media flow of the same game, a QUIC client racing two servers. Keying a session by the
/// client address alone makes the *first* destination win: every later datagram from that
/// port is written into the session opened for the first one, so the client's traffic goes
/// to a server it never addressed. The five-tuple is what identifies a UDP flow, and the
/// pair `(client, original destination)` is the part the relay can observe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKey {
    /// The client that sent the datagram.
    client: SocketAddr,
    /// The destination the kernel redirected it from.
    destination: SocketAddr,
}

/// One peer's established outbound session.
struct Peer {
    stats: Arc<DatagramStats>,
    /// The session correlation ID, taken from the first datagram that opened it.
    flow_id: daer_observe::FlowId,
    /// The outbound leg, shared with the reply pump that was spawned for it.
    datagrams: Arc<dyn DatagramTransport>,
    /// Last time this peer sent or received traffic, for idle reaping.
    ///
    /// Shared with the reply pump so unidirectional downstream UDP flows stay alive.
    last_seen_ms: Arc<AtomicU64>,
    /// When the session opened, so `last_seen_ms` can be a plain millisecond delta
    /// instead of an `Instant` that cannot live in an atomic.
    opened_at: Instant,
    /// Handle for the spawned reply pump task.
    ///
    /// Aborted when `Peer` is dropped (either by idle reaping or relay shutdown) so a
    /// silent peer cannot leak its reply pump task, receive buffer, or outbound transport.
    reply_pump: Option<tokio::task::AbortHandle>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(handle) = self.reply_pump.take() {
            self.stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
            handle.abort();
        }
    }
}

impl Peer {
    /// Records that this peer observed traffic just now.
    fn touch(&self) {
        touch_liveness(&self.last_seen_ms, self.opened_at);
    }
}

fn touch_liveness(last_seen_ms: &AtomicU64, opened_at: Instant) {
    last_seen_ms.store(opened_at.elapsed().as_millis() as u64, Ordering::Relaxed);
}

/// Outcome of looking up or opening a peer session.
enum PeerOutcome {
    /// An existing or newly opened stateful session.
    Ready(Arc<Peer>),
    /// Handled statelessly in-process without touching the session table.
    Reply(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>),
    /// Dropped because `peers.len() >= max_sessions`.
    Full,
    /// Dropped intentionally by the decision plane.
    Dropped,
    Rejected,
    /// Dropped because routing refused with an error or the outbound dial failed.
    Failed,
}

const MAX_PENDING_DATAGRAMS: usize = 256;
const NEGATIVE_REFUSAL_TTL: Duration = Duration::from_secs(10);
const NEGATIVE_REFUSAL_CAP: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Policy,
    Failure,
}

type RefusalKey = ((u64, u64), SessionKey);

/// Scope both outcomes to the same endpoints and configuration as the original decision.
struct NegativeRefusalCache {
    ttl: Duration,
    cap: usize,
    entries: HashMap<RefusalKey, (Instant, Refusal)>,
}

impl Default for NegativeRefusalCache {
    fn default() -> Self {
        Self::new(NEGATIVE_REFUSAL_TTL, NEGATIVE_REFUSAL_CAP)
    }
}

impl NegativeRefusalCache {
    fn new(ttl: Duration, cap: usize) -> Self {
        Self {
            ttl,
            cap,
            entries: HashMap::new(),
        }
    }

    fn lookup(&mut self, key: RefusalKey, now: Instant) -> Option<Refusal> {
        match self.entries.get(&key).copied() {
            Some((expires_at, reason)) if expires_at > now => Some(reason),
            Some(_) => {
                self.entries.remove(&key);
                None
            }
            None => None,
        }
    }

    fn insert(&mut self, key: RefusalKey, reason: Refusal, now: Instant) {
        if self.cap == 0 || self.ttl.is_zero() {
            return;
        }
        if self.entries.len() >= self.cap && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, &mut (expires_at, _)| expires_at > now);
            if self.entries.len() >= self.cap
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (expires_at, _))| *expires_at)
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (now + self.ttl, reason));
    }
}

/// Serve UDP until shutdown. A per-flow refusal never stops the ingress socket.
///
/// # Errors
///
/// Returns a socket error if the ingress itself fails.
pub async fn serve_datagrams(
    ingress: Arc<dyn DatagramIngress>,
    router: Arc<dyn DatagramRouter>,
    options: RelayOptions,
    stats: Arc<DatagramStats>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), RelayError> {
    let peers: Arc<Mutex<HashMap<SessionKey, Arc<Peer>>>> = Arc::new(Mutex::new(HashMap::new()));
    *stats
        .peers
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Arc::downgrade(&peers);
    let negative_refusals = Arc::new(Mutex::new(NegativeRefusalCache::default()));
    let mut workers = tokio::task::JoinSet::new();
    let _ = stats.session_limit.set(options.max_sessions);
    let occupancy = stats.workers.track();
    let mut buffer = vec![0u8; options.max_datagram_size];
    // A reap tick that does not depend on traffic: a silent relay would otherwise
    // never shrink its table, which is exactly the case where it grows.
    let reap_every = reap_interval(options.idle_timeout);
    let mut reaper = tokio::time::interval(reap_every);
    reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(shutdown);

    let service = DatagramService {
        ingress: Arc::clone(&ingress),
        router: Arc::clone(&router),
        options,
        stats: Arc::clone(&stats),
    };

    loop {
        occupancy.observe(workers.len());
        let received = tokio::select! {
            () = &mut shutdown => {
                // Drain the table under the lock so every `Peer::drop` aborts its reply
                // pump immediately on shutdown rather than waiting for anything else.
                let live = {
                    let mut table = peers.lock().await;
                    let live = table.len();
                    table.clear();
                    live
                };
                daer_observe::info!(daer_observe::EventCode::DatagramIngressStopped,
                    in_flight = live,
                    "datagram ingress stopped; aborting in-flight sessions"
                );
                return Ok(());
            }
            _ = reaper.tick() => {
                let reaped = reap_idle(&peers, &options).await;
                if reaped > 0 {
                    daer_observe::debug!(daer_observe::EventCode::DatagramReaped,reaped, "reaped idle datagram sessions");
                }
                continue;
            }
            result = workers.join_next(), if !workers.is_empty() => {
                if let Some(Err(error)) = result {
                    return Err(RelayError::Relay(std::io::Error::other(error)));
                }
                continue;
            }
            received = ingress.recv(&mut buffer) => received,
        };

        let datagram = match received {
            Ok(datagram) => datagram,
            // A refused datagram is not a socket failure: a previous send may have
            // provoked an ICMP error that surfaces on the next receive, and killing
            // the relay for that would take down every peer on the socket.
            Err(error) if is_per_datagram_error(&error) => {
                daer_observe::trace!(daer_observe::EventCode::DatagramIngressFailed,%error, "ingress datagram failed; continuing");
                continue;
            }
            Err(RelayError::Rejected(reject)) => {
                stats.dropped_failed.fetch_add(1, Ordering::Relaxed);
                daer_observe::debug!(daer_observe::EventCode::DatagramRejected,%reject, "dropped a datagram that was not redirected");
                continue;
            }
            Err(error) => return Err(error),
        };
        // Bound payload copies and outstanding writes independently of peer lifetime.
        if workers.len() >= MAX_PENDING_DATAGRAMS {
            stats.workers_full.fetch_add(1, Ordering::Relaxed);
            daer_observe::warn!(daer_observe::EventCode::DatagramWorkersFull,
                flow_id=%datagram.flow_id, limit=MAX_PENDING_DATAGRAMS,"datagram worker limit reached");
            continue;
        }
        let peer_address = datagram.source;
        let original_destination = datagram.destination;
        let received = datagram.len;
        let key = SessionKey {
            client: peer_address,
            destination: original_destination,
        };

        let peer = match peer_for(
            &peers,
            &negative_refusals,
            key,
            datagram.flow_id,
            &buffer[..received],
            &service,
        )
        .await
        {
            PeerOutcome::Ready(peer) => peer,
            PeerOutcome::Reply(reply) => {
                workers.spawn(reply);
                continue;
            }
            PeerOutcome::Full => {
                service.stats.sessions_full.fetch_add(1, Ordering::Relaxed);
                daer_observe::warn!(
                    daer_observe::EventCode::DatagramTableFull,
                    flow_id = %datagram.flow_id,
                    source = %peer_address,
                    destination = %original_destination,
                    max_sessions = service.options.max_sessions,
                    "datagram dropped: session table full"
                );
                continue;
            }
            PeerOutcome::Rejected => {
                stats.dropped_policy.fetch_add(1, Ordering::Relaxed);
                let counter = match datagram
                    .feedback
                    .map(|feedback| feedback.reject(&buffer[..received]))
                {
                    Some(Ok(true)) => &stats.reject_submitted,
                    Some(Err(error)) => {
                        daer_observe::debug!(daer_observe::EventCode::DatagramFeedbackFailed,flow_id=%datagram.flow_id,%error,"cannot submit datagram rejection");
                        &stats.reject_failed
                    }
                    _ => &stats.reject_suppressed,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            PeerOutcome::Dropped => {
                service.stats.dropped_policy.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            PeerOutcome::Failed => {
                service.stats.dropped_failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        // Liveness is "sent recently", so it is refreshed on every datagram, not only
        // when the session opened.
        peer.touch();

        let payload = buffer[..received].to_vec();
        service
            .stats
            .to_upstream
            .fetch_add(payload.len() as u64, Ordering::Relaxed);

        // Send on a task, not inline: a tunnel's `send` can await (a record write),
        // and blocking the receive loop on it would stall every other peer.
        let datagrams = Arc::clone(&peer.datagrams);
        let flow_id = peer.flow_id;
        let destination = original_destination;
        workers.spawn(async move {
            if let Err(error) = datagrams.send(&payload).await {
                daer_observe::warn!(
                    daer_observe::EventCode::DatagramForwardFailed,
                    flow_id = %flow_id,
                    destination = %destination,
                    %error,
                    "datagram forward failed"
                );
            }
        });
    }
}

/// Returns this flow's session, creating it if this is the first datagram of it.
///
/// The insert happens under the table lock so two concurrent first datagrams of the same
/// flow cannot race into two sessions — which would deliver every reply twice and
/// duplicate the routing decision's side effects.
async fn peer_for(
    peers: &Arc<Mutex<HashMap<SessionKey, Arc<Peer>>>>,
    negative_refusals: &Arc<Mutex<NegativeRefusalCache>>,
    key: SessionKey,
    flow_id: daer_observe::FlowId,
    initial_payload: &[u8],
    service: &DatagramService,
) -> PeerOutcome {
    let address = key.client;
    let original_destination = key.destination;
    // The lookup is a short critical section; the *opening* is not.
    //
    // The original version held this lock across `open_datagram(...).await` and
    // `connect(...).await`, so the first datagram from any peer blocked every other
    // operation on the table — including the reply pump of a session that was already
    // running. A DNS-tunnel workload (many peers, one table) turned that into observed
    // starvation: the session was recorded as opened and its `send` was never scheduled.
    // The lock now covers only what has to be atomic: the two lookups, and the insert that
    // makes a second concurrent first datagram join the session instead of racing it.
    {
        let table = peers.lock().await;
        if let Some(peer) = table.get(&key) {
            return PeerOutcome::Ready(Arc::clone(peer));
        }
    }

    let neg_key = (service.router.refusal_epoch(), key);
    let suppressed = negative_refusals
        .lock()
        .await
        .lookup(neg_key, Instant::now());
    if let Some(reason) = suppressed {
        daer_observe::trace!(
            daer_observe::EventCode::DatagramRefusalSuppressed,
            flow_id = %flow_id,
            source = %address,
            destination = %original_destination,
            "suppressed repeated datagram refusal"
        );
        return match reason {
            Refusal::Policy => PeerOutcome::Dropped,
            Refusal::Failure => PeerOutcome::Failed,
        };
    }

    let facts = FlowFacts {
        flow_id,
        source: address,
        destination: original_destination,
    };
    // One call, one answer: name acquisition, the routing decision, the target and the
    // connector (or stateless in-process reply) all come from the same generation and the
    // same call.
    let leg = match service.router.open_datagram(facts, initial_payload).await {
        Ok(DatagramAction::Session(leg)) => leg,
        Ok(DatagramAction::Reply(reply_future)) => {
            service
                .stats
                .to_upstream
                .fetch_add(initial_payload.len() as u64, Ordering::Relaxed);
            let ingress = Arc::clone(&service.ingress);
            let stats = Arc::clone(&service.stats);
            return PeerOutcome::Reply(Box::pin(async move {
                let Some(reply) = reply_future.await else {
                    return;
                };
                stats
                    .to_client
                    .fetch_add(reply.len() as u64, Ordering::Relaxed);
                if let Err(error) = ingress
                    .send_from(&reply, original_destination, address)
                    .await
                {
                    daer_observe::warn!(
                        daer_observe::EventCode::DatagramReplyFailed,
                        flow_id = %flow_id,
                        source = %address,
                        destination = %original_destination,
                        %error,
                        "datagram reply failed"
                    );
                }
            }));
        }
        Ok(action @ (DatagramAction::Drop | DatagramAction::Reject)) => {
            negative_refusals
                .lock()
                .await
                .insert(neg_key, Refusal::Policy, Instant::now());
            return if matches!(action, DatagramAction::Reject) {
                PeerOutcome::Rejected
            } else {
                PeerOutcome::Dropped
            };
        }
        Err(failure) => {
            let error = match failure {
                DatagramFailure::Transient(error) => error,
                DatagramFailure::Persistent(error) => {
                    negative_refusals.lock().await.insert(
                        neg_key,
                        Refusal::Failure,
                        Instant::now(),
                    );
                    error
                }
            };
            daer_observe::warn!(
                daer_observe::EventCode::DatagramFlowRefused,
                flow_id = %flow_id,
                source = %address,
                destination = %original_destination,
                %error,
                error_code = %error.code,
                "datagram flow refused"
            );
            return PeerOutcome::Failed;
        }
    };

    // Check table capacity before dialing so a full table never wastes an outbound connect,
    // while still allowing stateless `DatagramAction::Reply` flows (e.g. DNS :53) through.
    if peers.lock().await.len() >= service.options.max_sessions {
        return PeerOutcome::Full;
    }

    let recorder = TraceCollector::disabled();
    let established = match leg.connector.connect(&leg.target, &recorder).await {
        Ok(established) => established,
        Err(error) => {
            daer_observe::warn!(
                daer_observe::EventCode::DatagramSessionFailed,
                flow_id = %flow_id,
                source = %address,
                destination = %original_destination,
                %error,
                "datagram session failed"
            );
            return PeerOutcome::Failed;
        }
    };

    let datagrams: Arc<dyn DatagramTransport> = Arc::from(established.datagrams);

    // Re-check under the lock: two concurrent first datagrams of the same flow must end
    // with **one** session, or every reply is delivered twice. The loser drops the session it
    // opened, which costs one extra dial and keeps the invariant.
    let peer = {
        let mut table = peers.lock().await;
        if let Some(existing) = table.get(&key) {
            return PeerOutcome::Ready(Arc::clone(existing));
        }
        if table.len() >= service.options.max_sessions {
            return PeerOutcome::Full;
        }

        // Replies are pumped by their own task so a silent tunnel cannot stall the
        // ingress loop. The Peer owns its AbortHandle so idle reaping or relay shutdown
        // terminates the task and releases its buffer and transport immediately.
        let ingress = Arc::clone(&service.ingress);
        let stats = Arc::clone(&service.stats);
        // Weak reference prevents an Arc cycle (`peers -> Peer -> reply_pump -> peers`)
        // that would otherwise keep the table and reply pumps alive after shutdown.
        let peers_for_cleanup = Arc::downgrade(peers);
        let pump_datagrams = Arc::clone(&datagrams);
        let opened_at = Instant::now();
        let last_seen_ms = Arc::new(AtomicU64::new(0));
        let pump_last_seen_ms = Arc::clone(&last_seen_ms);
        let buffer_size = service
            .options
            .max_datagram_size
            .min(pump_datagrams.max_datagram_size())
            .max(1);
        let reply_pump = tokio::spawn(async move {
            let mut buffer = vec![0u8; buffer_size];
            loop {
                let received = match pump_datagrams.recv(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) => {
                        daer_observe::debug!(
                            daer_observe::EventCode::DatagramSessionClosed,
                            flow_id = %flow_id,
                            source = %address,
                            destination = %original_destination,
                            %error,
                            "datagram session closed"
                        );
                        break;
                    }
                };
                // Refresh liveness on server replies too so unidirectional downstream UDP
                // streams are not reaped while actively receiving data.
                touch_liveness(&pump_last_seen_ms, opened_at);
                stats
                    .to_client
                    .fetch_add(received as u64, Ordering::Relaxed);
                // The reply leaves **from the original destination**, not from the listener:
                // see `DatagramIngress::send_from`. Sending from the wildcard socket makes
                // every client discard the answer.
                if let Err(error) = ingress
                    .send_from(&buffer[..received], original_destination, address)
                    .await
                {
                    daer_observe::warn!(
                        daer_observe::EventCode::DatagramReplyFailed,
                        flow_id = %flow_id,
                        source = %address,
                        destination = %original_destination,
                        %error,
                        "datagram reply failed"
                    );
                    break;
                }
            }
            // Evict ourselves from the table immediately so a closed session does not
            // occupy a slot until `idle_timeout`. Match `flow_id` so a newer session for
            // the same key is never disturbed.
            if let Some(peers) = peers_for_cleanup.upgrade() {
                let mut table = peers.lock().await;
                if table.get(&key).is_some_and(|p| p.flow_id == flow_id) {
                    table.remove(&key);
                }
            }
        })
        .abort_handle();

        let previous = service
            .stats
            .active_sessions
            .fetch_add(1, Ordering::Relaxed);
        service
            .stats
            .peak_sessions
            .fetch_max(previous + 1, Ordering::Relaxed);
        let peer = Arc::new(Peer {
            stats: Arc::clone(&service.stats),
            flow_id,
            datagrams,
            last_seen_ms,
            opened_at,
            reply_pump: Some(reply_pump),
        });
        table.insert(key, Arc::clone(&peer));
        peer
    };
    service
        .stats
        .sessions_opened
        .fetch_add(1, Ordering::Relaxed);

    PeerOutcome::Ready(peer)
}

/// Removes sessions that have been silent longer than `idle_timeout`.
///
/// Runs on its own task rather than on every datagram: a reap per packet would pay a
/// table walk for the busiest socket on the box, and a relay with no traffic still
/// needs the table to shrink.
async fn reap_idle(peers: &Mutex<HashMap<SessionKey, Arc<Peer>>>, options: &RelayOptions) -> usize {
    let idle_ms = options.idle_timeout.as_millis() as u64;
    let mut table = peers.lock().await;
    let before = table.len();
    table.retain(|_, peer| {
        let silence = (peer.opened_at.elapsed().as_millis() as u64)
            .saturating_sub(peer.last_seen_ms.load(Ordering::Relaxed));
        silence < idle_ms
    });
    before - table.len()
}

/// How often to reap: often enough to reclaim within a session's lifetime, slow enough
/// to be free on a busy socket.
fn reap_interval(idle_timeout: Duration) -> Duration {
    (idle_timeout / 4).max(Duration::from_secs(1))
}

/// True for ingress errors that concern one datagram rather than the socket.
fn is_per_datagram_error(error: &RelayError) -> bool {
    match error {
        RelayError::Socket(error) => matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::UnexpectedEof
        ),
        RelayError::Rejected(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
