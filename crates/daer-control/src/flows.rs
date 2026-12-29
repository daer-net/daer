// SPDX-License-Identifier: AGPL-3.0-only

//! Live flow registry and RAII byte-counting wrappers for TCP and UDP flows (ADR-0068).
//!
//! Routing metadata (`domain`, `process`, `rule`, `outbound`, `node`) belongs in Layer 3
//! (`daer-control`), never in `daer-relay` (`[INV-RELAY-01]`). Every registered flow is tied
//! to an RAII [`FlowRegistrationGuard`] held by its [`TrackedUpstream`] (TCP) or
//! [`TrackedDatagramTransport`] (UDP), guaranteeing that normal completion, peer resets,
//! idle reaping, and administrative aborts never leak entries.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use daer_observe::FlowId;
use daer_outbound::Upstream;
use netune::{DatagramConnector, DatagramTransport, EstablishedDatagrams, NetError};
use netune_trace::TraceCollector;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::domain::DomainSource;
use crate::generation::GenerationId;

/// Layer-4 transport of an active flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowL4 {
    Tcp,
    Udp,
}

/// Static routing metadata captured when a flow is admitted.
#[derive(Debug, Clone)]
pub struct FlowRegistration {
    pub flow_id: FlowId,
    pub l4: FlowL4,
    pub generation: GenerationId,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub domain: Option<String>,
    pub domain_source: Option<DomainSource>,
    pub process: Option<String>,
    pub rule: String,
    pub outbound: String,
    pub node: Option<String>,
}

/// Point-in-time snapshot of one live flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub flow_id: FlowId,
    pub l4: FlowL4,
    pub generation: GenerationId,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub domain: Option<String>,
    pub domain_source: Option<DomainSource>,
    pub process: Option<String>,
    pub rule: String,
    pub outbound: String,
    pub node: Option<String>,
    pub started_at_ms: u64,
    pub to_upstream: u64,
    pub to_client: u64,
}

#[derive(Debug)]
struct ActiveFlowEntry {
    meta: FlowRegistration,
    started_at_ms: u64,
    to_upstream: Arc<AtomicU64>,
    to_client: Arc<AtomicU64>,
}

/// Process-wide table of active TCP flows and UDP sessions, shared across generations.
#[derive(Debug, Default)]
pub struct ActiveFlowRegistry {
    entries: RwLock<HashMap<FlowId, ActiveFlowEntry>>,
}

impl ActiveFlowRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one active flow and returns its RAII drop guard plus live byte counters.
    #[must_use]
    pub fn register(
        self: &Arc<Self>,
        meta: FlowRegistration,
    ) -> (FlowRegistrationGuard, Arc<AtomicU64>, Arc<AtomicU64>) {
        let flow_id = meta.flow_id;
        let to_upstream = Arc::new(AtomicU64::new(0));
        let to_client = Arc::new(AtomicU64::new(0));
        let entry = ActiveFlowEntry {
            meta,
            started_at_ms: now_ms(),
            to_upstream: Arc::clone(&to_upstream),
            to_client: Arc::clone(&to_client),
        };
        self.entries
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(flow_id, entry);
        let guard = FlowRegistrationGuard {
            registry: Arc::clone(self),
            flow_id,
        };
        (guard, to_upstream, to_client)
    }

    /// Current number of tracked flows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    /// True when no active flows are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lists active flows matching the optional filters, newest first.
    ///
    /// Returns `(total_matching, records)` so callers know whether `limit` truncated the view.
    #[must_use]
    pub fn list(
        &self,
        l4: Option<FlowL4>,
        election: Option<&str>,
        node: Option<&str>,
        limit: Option<usize>,
    ) -> (usize, Vec<FlowRecord>) {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let mut records: Vec<FlowRecord> = guard
            .values()
            .filter(|entry| {
                l4.is_none_or(|want| entry.meta.l4 == want)
                    && election.is_none_or(|want| entry.meta.outbound == want)
                    && node.is_none_or(|want| entry.meta.node.as_deref() == Some(want))
            })
            .map(|entry| FlowRecord {
                flow_id: entry.meta.flow_id,
                l4: entry.meta.l4,
                generation: entry.meta.generation,
                source: entry.meta.source,
                destination: entry.meta.destination,
                domain: entry.meta.domain.clone(),
                domain_source: entry.meta.domain_source,
                process: entry.meta.process.clone(),
                rule: entry.meta.rule.clone(),
                outbound: entry.meta.outbound.clone(),
                node: entry.meta.node.clone(),
                started_at_ms: entry.started_at_ms,
                to_upstream: entry.to_upstream.load(Ordering::Relaxed),
                to_client: entry.to_client.load(Ordering::Relaxed),
            })
            .collect();
        drop(guard);

        records.sort_by(|a, b| {
            b.started_at_ms
                .cmp(&a.started_at_ms)
                .then_with(|| b.flow_id.get().cmp(&a.flow_id.get()))
        });
        let total = records.len();
        if let Some(limit) = limit {
            records.truncate(limit);
        }
        (total, records)
    }

    /// Resolves matching active flow IDs split into `(tcp_ids, udp_ids)` for closing.
    #[must_use]
    pub fn matching_ids(
        &self,
        flow_id: Option<FlowId>,
        election: Option<&str>,
        node: Option<&str>,
        all: bool,
    ) -> (Vec<FlowId>, Vec<FlowId>) {
        let guard = self
            .entries
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for entry in guard.values() {
            let matches = all
                || (flow_id.is_none_or(|want| entry.meta.flow_id == want)
                    && election.is_none_or(|want| entry.meta.outbound == want)
                    && node.is_none_or(|want| entry.meta.node.as_deref() == Some(want)));
            if !matches {
                continue;
            }
            match entry.meta.l4 {
                FlowL4::Tcp => tcp.push(entry.meta.flow_id),
                FlowL4::Udp => udp.push(entry.meta.flow_id),
            }
        }
        (tcp, udp)
    }
}

/// RAII guard removing a flow from [`ActiveFlowRegistry`] on drop.
#[derive(Debug)]
pub struct FlowRegistrationGuard {
    registry: Arc<ActiveFlowRegistry>,
    flow_id: FlowId,
}

impl Drop for FlowRegistrationGuard {
    fn drop(&mut self) {
        self.registry
            .entries
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.flow_id);
    }
}

/// TCP upstream stream carrying optional live flow accounting and RAII deregistration.
pub struct TrackedUpstream {
    inner: Upstream,
    to_upstream: Option<Arc<AtomicU64>>,
    to_client: Option<Arc<AtomicU64>>,
    _guard: Option<FlowRegistrationGuard>,
}

impl std::fmt::Debug for TrackedUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedUpstream")
            .field("tracked", &self._guard.is_some())
            .finish_non_exhaustive()
    }
}

impl TrackedUpstream {
    /// Wraps an upstream stream without registering it (used for in-process DNS replies or
    /// standalone tests without a flow registry).
    #[must_use]
    pub fn untracked(inner: Upstream) -> Self {
        Self {
            inner,
            to_upstream: None,
            to_client: None,
            _guard: None,
        }
    }

    /// Wraps an upstream stream and binds its lifecycle to `registry`.
    #[must_use]
    pub fn tracked(
        inner: Upstream,
        registry: &Arc<ActiveFlowRegistry>,
        meta: FlowRegistration,
    ) -> Self {
        let (guard, to_upstream, to_client) = registry.register(meta);
        Self {
            inner,
            to_upstream: Some(to_upstream),
            to_client: Some(to_client),
            _guard: Some(guard),
        }
    }
}

impl AsyncRead for TrackedUpstream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll
            && let Some(counter) = &self.to_client
        {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                counter.fetch_add(delta as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl AsyncWrite for TrackedUpstream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &poll
            && *written > 0
            && let Some(counter) = &self.to_upstream
        {
            counter.fetch_add(*written as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = &poll
            && *written > 0
            && let Some(counter) = &self.to_upstream
        {
            counter.fetch_add(*written as u64, Ordering::Relaxed);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wraps a [`DatagramConnector`] so an established UDP session registers itself in
/// [`ActiveFlowRegistry`] and deregisters automatically when dropped.
pub struct TrackedDatagramConnector {
    inner: Arc<dyn DatagramConnector>,
    registry: Arc<ActiveFlowRegistry>,
    meta: FlowRegistration,
}

impl std::fmt::Debug for TrackedDatagramConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedDatagramConnector")
            .field("flow_id", &self.meta.flow_id)
            .finish_non_exhaustive()
    }
}

impl TrackedDatagramConnector {
    /// Creates a tracked datagram connector for one decided UDP flow.
    #[must_use]
    pub fn new(
        inner: Arc<dyn DatagramConnector>,
        registry: Arc<ActiveFlowRegistry>,
        meta: FlowRegistration,
    ) -> Self {
        Self {
            inner,
            registry,
            meta,
        }
    }
}

impl DatagramConnector for TrackedDatagramConnector {
    fn connect<'a>(
        &'a self,
        authority: &'a str,
        recorder: &'a TraceCollector,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<EstablishedDatagrams, NetError>> + Send + 'a>,
    > {
        let inner = Arc::clone(&self.inner);
        let registry = Arc::clone(&self.registry);
        let meta = self.meta.clone();
        Box::pin(async move {
            let established = inner.connect(authority, recorder).await?;
            let (guard, to_upstream, to_client) = registry.register(meta);
            Ok(EstablishedDatagrams {
                datagrams: Box::new(TrackedDatagramTransport {
                    inner: established.datagrams,
                    to_upstream,
                    to_client,
                    _guard: guard,
                }),
                local_port: established.local_port,
            })
        })
    }
}

struct TrackedDatagramTransport {
    inner: Box<dyn DatagramTransport>,
    to_upstream: Arc<AtomicU64>,
    to_client: Arc<AtomicU64>,
    _guard: FlowRegistrationGuard,
}

impl DatagramTransport for TrackedDatagramTransport {
    fn max_datagram_size(&self) -> usize {
        self.inner.max_datagram_size()
    }

    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>> {
        let counter = Arc::clone(&self.to_upstream);
        Box::pin(async move {
            let sent = self.inner.send(payload).await?;
            if sent > 0 {
                counter.fetch_add(sent as u64, Ordering::Relaxed);
            }
            Ok(sent)
        })
    }

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>> {
        let counter = Arc::clone(&self.to_client);
        Box::pin(async move {
            let received = self.inner.recv(buffer).await?;
            if received > 0 {
                counter.fetch_add(received as u64, Ordering::Relaxed);
            }
            Ok(received)
        })
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn meta(id: u64, l4: FlowL4, outbound: &str, node: Option<&str>) -> FlowRegistration {
        FlowRegistration {
            flow_id: FlowId::new(id),
            l4,
            generation: GenerationId::new(1),
            source: "127.0.0.1:40000".parse().unwrap(),
            destination: "1.1.1.1:443".parse().unwrap(),
            domain: Some("example.com".to_owned()),
            domain_source: Some(DomainSource::Sniff),
            process: Some("curl".to_owned()),
            rule: "rule 0".to_owned(),
            outbound: outbound.to_owned(),
            node: node.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn tracked_upstream_counts_bytes_live_and_deregisters_on_drop() {
        let registry = Arc::new(ActiveFlowRegistry::new());
        let (local, mut remote) = tokio::io::duplex(64);
        let mut tracked = TrackedUpstream::tracked(
            Box::new(local),
            &registry,
            meta(1, FlowL4::Tcp, "proxy", Some("hk-01")),
        );

        assert_eq!(registry.len(), 1);
        tracked.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        remote.read_exact(&mut buf).await.expect("read");
        remote.write_all(b"pong!").await.expect("write");
        let mut rbuf = [0u8; 5];
        tracked.read_exact(&mut rbuf).await.expect("read");

        let (total, rows) = registry.list(Some(FlowL4::Tcp), Some("proxy"), Some("hk-01"), None);
        assert_eq!(total, 1);
        assert_eq!(rows[0].to_upstream, 4);
        assert_eq!(rows[0].to_client, 5);
        assert_eq!(rows[0].process.as_deref(), Some("curl"));

        drop(tracked);
        assert!(registry.is_empty(), "RAII drop must clear active flow");
    }

    #[test]
    fn matching_ids_splits_tcp_and_udp_by_selector() {
        let registry = Arc::new(ActiveFlowRegistry::new());
        let (_g1, _, _) = registry.register(meta(1, FlowL4::Tcp, "proxy", Some("hk-01")));
        let (_g2, _, _) = registry.register(meta(2, FlowL4::Udp, "proxy", Some("hk-01")));
        let (_g3, _, _) = registry.register(meta(3, FlowL4::Tcp, "direct", None));

        let (tcp, udp) = registry.matching_ids(None, Some("proxy"), None, false);
        assert_eq!(tcp, vec![FlowId::new(1)]);
        assert_eq!(udp, vec![FlowId::new(2)]);

        let (tcp_all, udp_all) = registry.matching_ids(None, None, None, true);
        assert_eq!(tcp_all.len(), 2);
        assert_eq!(udp_all.len(), 1);
    }
}
