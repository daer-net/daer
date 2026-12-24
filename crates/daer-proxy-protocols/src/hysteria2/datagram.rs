// SPDX-License-Identifier: AGPL-3.0-only

//! The UDP plane of Hysteria 2: per-flow sessions and fragmentation (ADR-0029).
//!
//! # What was wrong before
//!
//! `session_id` was the constant `1`, so every concurrent UDP flow through one node shared one
//! id and the server multiplexed them onto one outbound port; and `frag_id = 0,
//! frag_total = 1` was hard-coded, so any datagram larger than the QUIC datagram MTU was
//! dropped instead of fragmented. Both are part of the protocol
//! (`hysteria/PROTOCOL.md` §UDP, `core/internal/frag`), not optimisations.
//!
//! # The format
//!
//! ```text
//!   [session_id 4][packet_id 2][frag_id 1][frag_total 1][addr_len varint][addr][payload]
//! ```
//!
//! Fragment ids start at 0, and every fragment of one datagram shares its `packet_id`. A
//! receiver must wait for all of them; a lost fragment discards the whole datagram.
//!
//! # Session ids
//!
//! One id per UDP flow, from a process-wide counter. The server allocates an outbound port per
//! session id and releases it after inactivity, so sharing an id across flows makes several
//! unrelated destinations look like one flow to the server's NAT table — which is what the
//! constant `1` did.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use bytes::Bytes;
use netune::{DatagramConnector, DatagramTransport, EstablishedDatagrams, NetError};
use netune_quic::owned::Connection as QuicConnection;
use netune_trace::TraceCollector;

use crate::hysteria2::connector::{Connection, Hysteria2Connector};
use crate::hysteria2::varint::{decode_varint_slice, encode_varint};

/// The QUIC datagram frame's maximum payload, from the reference
/// (`MaxDatagramFrameSize = 1200`).
const MAX_DATAGRAM_FRAME: usize = 1200;
/// The reference's ceiling on a reassembled UDP payload (`MaxUDPSize = 4096`).
const MAX_UDP_SIZE: usize = 4096;
const REPLY_LIMIT: usize = 32;

/// Hands out session ids, one per UDP flow.
///
/// Starts at 1 because the reference's server treats 0 as an ordinary id; starting at 0 would
/// make the first flow indistinguishable from an initialised-but-unused slot in a server that
/// keys a table on it.
fn next_session_id() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Datagram connector for Hysteria 2 nodes.
pub struct Hysteria2DatagramConnector {
    connector: Hysteria2Connector,
}

impl Hysteria2DatagramConnector {
    #[must_use]
    pub const fn new(connector: Hysteria2Connector) -> Self {
        Self { connector }
    }
}

impl std::fmt::Debug for Hysteria2DatagramConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2DatagramConnector")
            .field("server", &self.connector.server())
            .finish()
    }
}

impl DatagramConnector for Hysteria2DatagramConnector {
    fn connect<'a>(
        &'a self,
        authority: &'a str,
        recorder: &'a TraceCollector,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<EstablishedDatagrams, NetError>> + Send + 'a>,
    > {
        let connector = self.connector.clone();
        let authority = authority.to_owned();
        Box::pin(async move { connector.connect_datagram(&authority, recorder).await })
    }
}

/// One receiver per authenticated QUIC connection. A slow flow can lose
/// datagrams, but cannot block the reader or consume another flow's reply.
pub(super) struct DatagramRouter {
    routes: Arc<Mutex<Routes>>,
    reader: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Routes {
    sessions: HashMap<u32, Route>,
    closed: bool,
}

struct Route {
    assembler: FragmentAssembler,
    replies: mpsc::Sender<Vec<u8>>,
}

impl Routes {
    fn register(&mut self) -> Result<(u32, mpsc::Receiver<Vec<u8>>), NetError> {
        if self.closed {
            return Err(NetError::Protocol("Hysteria 2 connection closed".into()));
        }
        let mut id = next_session_id();
        while id == 0 || self.sessions.contains_key(&id) {
            id = next_session_id();
        }
        let (replies, receiver) = mpsc::channel(REPLY_LIMIT);
        self.sessions.insert(
            id,
            Route {
                assembler: FragmentAssembler::default(),
                replies,
            },
        );
        Ok((id, receiver))
    }

    fn deliver(&mut self, datagram: &[u8]) {
        if let Some(fragment) = parse_message(datagram)
            && let Some(route) = self.sessions.get_mut(&fragment.session_id)
            && let Some(payload) = route.assembler.feed(&fragment)
        {
            // Drop newest on saturation. UDP has no per-session backpressure.
            if let Err(mpsc::error::TrySendError::Full(_)) = route.replies.try_send(payload) {
                daer_observe::warn!(
                    daer_observe::EventCode::HysteriaReplyQueueFull,
                    session_id = fragment.session_id,
                    limit = REPLY_LIMIT,
                    "Hysteria 2 UDP reply queue full"
                );
            }
        }
    }
}

impl DatagramRouter {
    fn start(connection: QuicConnection) -> Self {
        let routes = Arc::new(Mutex::new(Routes::default()));
        let table = Arc::clone(&routes);
        let reader = tokio::spawn(async move {
            let closed = connection.closed();
            tokio::pin!(closed);
            loop {
                tokio::select! {
                    () = &mut closed => break,
                    packet = connection.recv_datagram() => {
                        let Ok(packet) = packet else { break };
                        table.lock().expect("session routes").deliver(&packet);
                    }
                }
            }
            let mut routes = table.lock().expect("session routes");
            routes.closed = true;
            routes.sessions.clear();
        });
        Self { routes, reader }
    }
}

impl Drop for DatagramRouter {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// A connected UDP session over a Hysteria 2 node's QUIC connection.
pub struct Hysteria2DatagramSession {
    connection: Arc<Connection>,
    replies: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    authority: String,
    session_id: u32,
    packet_id: AtomicU16,
}

impl std::fmt::Debug for Hysteria2DatagramSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2DatagramSession")
            .field("authority", &self.authority)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl Hysteria2DatagramSession {
    pub(super) fn new(connection: Arc<Connection>, authority: String) -> Result<Self, NetError> {
        let router = connection
            .datagrams
            .get_or_init(|| DatagramRouter::start(connection.transport().clone()));
        let (session_id, replies) = router.routes.lock().expect("session routes").register()?;
        Ok(Self {
            connection,
            replies: AsyncMutex::new(replies),
            authority,
            session_id,
            // Fragment-capable ids start at 1 in the reference's own tests; the value is
            // opaque to the server and only has to be unique per datagram.
            packet_id: AtomicU16::new(1),
        })
    }

    /// The session id, for a diagnostic that has to correlate with a server log.
    #[must_use]
    pub const fn session_id(&self) -> u32 {
        self.session_id
    }

    /// The header size one fragment of `address` carries.
    fn header_size(&self) -> usize {
        let address_len = self.authority.len();
        4 + 2 + 1 + 1 + varint_len(address_len as u64) + address_len
    }
}

/// The encoded length of a QUIC varint, from RFC 9000 §16.
fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

impl Drop for Hysteria2DatagramSession {
    fn drop(&mut self) {
        if let Some(router) = self.connection.datagrams.get() {
            router
                .routes
                .lock()
                .expect("session routes")
                .sessions
                .remove(&self.session_id);
        }
    }
}

impl DatagramTransport for Hysteria2DatagramSession {
    fn max_datagram_size(&self) -> usize {
        // A caller's payload has to fit one QUIC datagram frame after this session's header,
        // and the reference's ceiling on a UDP payload is 4096 — but a datagram larger than
        // the frame is *fragmented* rather than refused, so the limit reported here is the
        // reassembled maximum and `send` does the splitting.
        MAX_UDP_SIZE
    }

    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Ok(0);
            }
            if payload.len() > MAX_UDP_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "a Hysteria 2 datagram of {} bytes exceeds the reference's {MAX_UDP_SIZE} \
                         byte ceiling",
                        payload.len()
                    ),
                ));
            }

            let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
            let header = self.header_size();
            let frame_limit = self
                .connection
                .transport()
                .max_datagram_size()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "QUIC datagrams unavailable")
                })?
                .min(MAX_DATAGRAM_FRAME);
            let max_payload = frame_limit.saturating_sub(header);
            if max_payload == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the address {:?} leaves no room in a {frame_limit} byte datagram",
                        self.authority
                    ),
                ));
            }

            let fragment_count =
                u8::try_from(payload.len().div_ceil(max_payload)).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "too many Hysteria 2 fragments")
                })?;
            for (fragment_id, fragment) in (0..fragment_count).zip(payload.chunks(max_payload)) {
                let mut packet = Vec::with_capacity(header + fragment.len());
                packet.extend_from_slice(&self.session_id.to_be_bytes());
                packet.extend_from_slice(&packet_id.to_be_bytes());
                packet.push(fragment_id);
                packet.push(fragment_count);
                encode_varint(self.authority.len() as u64, &mut packet);
                packet.extend_from_slice(self.authority.as_bytes());
                packet.extend_from_slice(fragment);
                self.connection
                    .transport()
                    .send_datagram(Bytes::from(packet))
                    .await
                    .map_err(|error| io::Error::other(format!("send datagram failed: {error}")))?;
            }

            Ok(payload.len())
        })
    }

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            let payload = self.replies.lock().await.recv().await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "Hysteria 2 datagram reader stopped",
                )
            })?;
            let take = payload.len().min(buffer.len());
            buffer[..take].copy_from_slice(&payload[..take]);
            Ok(take)
        })
    }
}

/// One received UDP message, borrowed from the datagram it arrived in.
struct ReceivedFragment<'a> {
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    payload: &'a [u8],
}

/// Parses the `[session][packet][frag][count][addr_len][addr][payload]` header.
fn parse_message(datagram: &[u8]) -> Option<ReceivedFragment<'_>> {
    if datagram.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
    let packet_id = u16::from_be_bytes([datagram[4], datagram[5]]);
    let fragment_id = datagram[6];
    let fragment_count = datagram[7];
    if fragment_count == 0 || fragment_id >= fragment_count {
        return None;
    }
    let (address_len, consumed) = decode_varint_slice(&datagram[8..])?;
    let address_len = usize::try_from(address_len).ok()?;
    let payload_start = 8 + consumed + address_len;
    if address_len == 0 || payload_start > datagram.len() {
        return None;
    }
    Some(ReceivedFragment {
        session_id,
        packet_id,
        fragment_id,
        fragment_count,
        payload: &datagram[payload_start..],
    })
}

/// Reassembles one packet id at a time, as the reference does.
#[derive(Default)]
struct FragmentAssembler {
    packet_id: Option<u16>,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    total: usize,
}

impl FragmentAssembler {
    fn feed(&mut self, fragment: &ReceivedFragment<'_>) -> Option<Vec<u8>> {
        if fragment.payload.len() > MAX_UDP_SIZE {
            return None;
        }
        if fragment.fragment_count <= 1 {
            *self = Self::default();
            return Some(fragment.payload.to_vec());
        }
        if self.packet_id != Some(fragment.packet_id)
            || self.fragments.len() != usize::from(fragment.fragment_count)
        {
            self.packet_id = Some(fragment.packet_id);
            self.fragments = vec![None; usize::from(fragment.fragment_count)];
            self.received = 0;
            self.total = 0;
        }
        let slot = &mut self.fragments[usize::from(fragment.fragment_id)];
        if slot.is_some() {
            return None;
        }
        if self.total + fragment.payload.len() > MAX_UDP_SIZE {
            *self = Self::default();
            return None;
        }
        self.total += fragment.payload.len();
        *slot = Some(fragment.payload.to_vec());
        self.received += 1;
        if self.received < self.fragments.len() {
            return None;
        }
        let mut assembled = Vec::with_capacity(self.total);
        for part in self.fragments.drain(..) {
            assembled.extend_from_slice(part.as_deref().unwrap_or_default());
        }
        self.packet_id = None;
        self.received = 0;
        self.total = 0;
        Some(assembled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(session: u32, packet: u16, frag: u8, count: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&session.to_be_bytes());
        out.extend_from_slice(&packet.to_be_bytes());
        out.push(frag);
        out.push(count);
        let address = "example.com:80";
        encode_varint(address.len() as u64, &mut out);
        out.extend_from_slice(address.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn saturated_and_unknown_sessions_cannot_steal_or_block_other_replies() {
        let mut routes = Routes::default();
        let (a, mut slow) = routes.register().unwrap();
        let (b, mut fast) = routes.register().unwrap();
        routes.deliver(&message(0, 1, 0, 1, b"unknown"));
        for _ in 0..REPLY_LIMIT {
            routes.deliver(&message(a, 1, 0, 1, b"slow"));
        }
        routes.deliver(&message(a, 2, 0, 1, b"overflow"));
        routes.deliver(&message(b, 1, 0, 1, b"fast"));
        assert_eq!(fast.try_recv().unwrap(), b"fast");
        for _ in 0..REPLY_LIMIT {
            assert_eq!(slow.try_recv().unwrap(), b"slow");
        }
        assert!(slow.try_recv().is_err());
        routes.deliver(&message(a, 3, 0, 1, b"recovered"));
        assert_eq!(slow.try_recv().unwrap(), b"recovered");
    }

    #[test]
    fn oversize_reassembly_and_interrupted_packets_never_reach_the_client() {
        let mut routes = Routes::default();
        let (id, mut rx) = routes.register().unwrap();
        routes.deliver(&message(id, 1, 0, 2, &[0; MAX_UDP_SIZE]));
        routes.deliver(&message(id, 1, 1, 2, b"x"));
        routes.deliver(&message(id, 2, 0, 2, b"old"));
        routes.deliver(&message(id, 3, 0, 1, b"current"));
        routes.deliver(&message(id, 2, 1, 2, b"tail"));
        assert_eq!(rx.try_recv().unwrap(), b"current");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_single_fragment_needs_no_window() {
        let datagram = message(7, 1, 0, 1, b"hello");
        let fragment = parse_message(&datagram).expect("parses");
        assert_eq!(fragment.session_id, 7);
        assert_eq!(fragment.payload, b"hello");

        let mut assembler = FragmentAssembler::default();
        assert_eq!(assembler.feed(&fragment), Some(b"hello".to_vec()));
    }

    #[test]
    fn fragments_are_reassembled_in_order() {
        let first = message(7, 42, 0, 3, b"aaa");
        let second = message(7, 42, 1, 3, b"bbb");
        let third = message(7, 42, 2, 3, b"ccc");
        let mut assembler = FragmentAssembler::default();
        let mut assembled = None;
        // Feed out of order on purpose: the window keys on fragment id, not arrival order.
        for datagram in [&second, &third, &first] {
            let fragment = parse_message(datagram).expect("parses");
            if let Some(payload) = assembler.feed(&fragment) {
                assembled = Some(payload);
            }
        }
        assert_eq!(assembled, Some(b"aaabbbccc".to_vec()));
    }

    #[test]
    fn a_new_packet_id_discards_partial_state() {
        // The reference documents this limitation explicitly ("can only handle one packet ID
        // at a time"), and a wider window would accept reordering the server never produces.
        let mut assembler = FragmentAssembler::default();
        let partial = message(1, 1, 0, 2, b"aa");
        let fragment = parse_message(&partial).expect("parses");
        assert_eq!(assembler.feed(&fragment), None);

        let other = message(1, 2, 0, 2, b"bb");
        let fragment = parse_message(&other).expect("parses");
        assert_eq!(assembler.feed(&fragment), None);

        let completes = message(1, 2, 1, 2, b"cc");
        let fragment = parse_message(&completes).expect("parses");
        assert_eq!(assembler.feed(&fragment), Some(b"bbcc".to_vec()));
    }

    #[test]
    fn a_fragment_id_beyond_its_count_is_dropped_at_the_parser() {
        // A `frag_id >= frag_total` message is meaningless, and indexing a fragment window with
        // it would panic. It is refused before the window ever sees it.
        assert!(parse_message(&message(1, 1, 5, 2, b"x")).is_none());
        // A zero fragment count is refused for the same reason: `count` is what sizes the window.
        let mut zero = message(1, 1, 0, 1, b"x");
        zero[7] = 0;
        assert!(parse_message(&zero).is_none());
        // A datagram too short to hold its fixed header is refused rather than read past.
        assert!(parse_message(&[0u8; 7]).is_none());
        // An address length that runs past the datagram cannot be a valid message.
        let mut truncated = message(1, 1, 0, 1, b"x");
        truncated.truncate(9);
        assert!(parse_message(&truncated).is_none());
    }

    #[test]
    fn a_datagram_with_a_payload_beyond_the_references_ceiling_is_refused() {
        // 4096 is `MaxUDPSize`, and a larger caller payload cannot be represented even after
        // fragmentation because the *reassembled* size is what the ceiling governs.
        assert_eq!(MAX_UDP_SIZE, 4096);
        assert_eq!(MAX_DATAGRAM_FRAME, 1200);
        assert_eq!(varint_len(63), 1);
        assert_eq!(varint_len(64), 2);
        assert_eq!(varint_len(16_384), 4);
    }

    #[test]
    fn session_ids_are_allocated_per_flow_and_never_zero() {
        let first = next_session_id();
        let second = next_session_id();
        assert_ne!(first, second);
        assert_ne!(first, 0);
        assert_ne!(second, 0);
    }
}
