// SPDX-License-Identifier: AGPL-3.0-only

//! Unified NDJSON v1 Unix-socket IPC server (ADR-0068).
//!
//! Serves both `/run/daer/status.sock` (`SocketScope::Read`) and `/run/daer/admin.sock`
//! (`SocketScope::Admin`) using one bounded dispatcher with isolated unary and streaming
//! concurrency pools so long-lived frontends can never starve CLI or incident diagnostics.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use daer_control::{
    ActiveFlowRegistry, DatapathStatus, ElectionHealth, ElectionIdentity, FlowL4 as ControlFlowL4,
    Generations, GroupIdentity, NodeIdentity,
};
use daer_ipc::{
    ActiveFlowView, AssetsStatusResult, CapacitySnapshot, DEFAULT_METRICS_INTERVAL_MS,
    DaemonReloadParams, DaemonReloadResult, DatagramSnapshot, DatapathSnapshot, DnsSnapshot,
    DnsWorkersCapacity, ElectionCandidateView, ElectionHealthView, ElectionProbeParams,
    ElectionProbeResult, ElectionResetParams, ElectionResetResult, ElectionSetParams,
    ElectionSetResult, ElectionView, ElectionsListParams, ElectionsListResult, ErrorBody,
    ErrorCode, FallbackRuleView, FlowL4, FlowsCloseParams, FlowsCloseResult, FlowsListParams,
    FlowsListResult, FlowsSnapshot, GenerationSnapshot, GroupView, GroupsListResult,
    MAX_METRICS_INTERVAL_MS, MAX_REQUEST_BYTES, MIN_METRICS_INTERVAL_MS, Method, MetricsSample,
    NodeProbeOutcome, NodeView, NodesListParams, NodesListResult, PROTOCOL_VERSION,
    ProcessCapacity, ReloadScope, Request, RequestId, Response, RouteExplainParams,
    RouteExplainResult, RoutePredicateView, RouteTraceRuleView, RuleView, RulesListResult,
    SNAPSHOT_SCHEMA, SelectionSnapshot, SocketScope, StatusSnapshot, StreamEventKind, StreamFrame,
    SubscribeAck, SubscribeEventsParams, SubscribeMetricsParams, SystemInfoResult, TcpCapacity,
    UdpCapacity, WorkerOccupancy, decode_request_line, encode_line,
};
use daer_relay::Supervisor;
use daer_relay::relay::DatagramStats;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::events::{EventBus, level_rank, matches_filter};

const MAX_RPC_CLIENTS: usize = 16;
const MAX_STREAM_CLIENTS: usize = 8;
const FIRST_REQUEST_READ_DEADLINE: Duration = Duration::from_secs(5);
const PERSISTENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const STANDARD_EXEC_DEADLINE: Duration = Duration::from_secs(5);
const LONG_EXEC_DEADLINE: Duration = Duration::from_secs(30);
const STREAM_WRITE_DEADLINE: Duration = Duration::from_secs(2);

/// Reload request sent from `admin.sock` (`daemon.reload`) into the daemon's serialized
/// signal/reload loop so `SIGHUP` and IPC reloads share one single-flight path.
#[derive(Debug)]
pub struct ReloadCommand {
    pub scope: ReloadScope,
    pub peer_uid: u32,
    pub peer_pid: i32,
    pub reply: oneshot::Sender<Result<DaemonReloadResult, ErrorBody>>,
}

/// Shared daemon state exposed to both `status.sock` and `admin.sock`.
pub struct IpcContext {
    pub generations: Arc<Generations>,
    pub ids: Arc<daer_observe::Ids>,
    pub supervisor: Supervisor,
    pub flows: Arc<ActiveFlowRegistry>,
    pub datagram_stats: Option<Arc<DatagramStats>>,
    pub dns_resolver: Option<Arc<daer_dns::Resolver>>,
    pub bpf_snapshot: Arc<Mutex<Option<daer_ebpf::telemetry::BpfCounters>>>,
    pub datapath: DatapathStatus,
    pub datapath_port: u16,
    pub datapath_namespace: Option<String>,
    pub udp_reject: bool,
    pub config_path: Option<PathBuf>,
    pub started: Instant,
    pub assets: Arc<RwLock<AssetsStatusResult>>,
    pub events: EventBus,
    pub reload_tx: Option<mpsc::Sender<ReloadCommand>>,
    pub shutdown: watch::Receiver<bool>,
    probing: Arc<tokio::sync::Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for IpcContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcContext")
            .field("datapath_port", &self.datapath_port)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl IpcContext {
    /// Creates an IPC context with initialized per-election probe coordination.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        generations: Arc<Generations>,
        ids: Arc<daer_observe::Ids>,
        supervisor: Supervisor,
        flows: Arc<ActiveFlowRegistry>,
        datagram_stats: Option<Arc<DatagramStats>>,
        dns_resolver: Option<Arc<daer_dns::Resolver>>,
        bpf_snapshot: Arc<Mutex<Option<daer_ebpf::telemetry::BpfCounters>>>,
        datapath: DatapathStatus,
        datapath_port: u16,
        datapath_namespace: Option<String>,
        udp_reject: bool,
        config_path: Option<PathBuf>,
        started: Instant,
        assets: Arc<RwLock<AssetsStatusResult>>,
        events: EventBus,
        reload_tx: Option<mpsc::Sender<ReloadCommand>>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            generations,
            ids,
            supervisor,
            flows,
            datagram_stats,
            dns_resolver,
            bpf_snapshot,
            datapath,
            datapath_port,
            datapath_namespace,
            udp_reject,
            config_path,
            started,
            assets,
            events,
            reload_tx,
            shutdown,
            probing: Arc::new(tokio::sync::Mutex::new(HashSet::new())),
        }
    }

    /// Assembles a live, typed [`StatusSnapshot`] directly from in-memory atomics and cached
    /// BPF counters (zero disk I/O, zero kernel map walks).
    #[must_use]
    pub fn build_snapshot(&self) -> StatusSnapshot {
        let generation = self.generations.current();
        let router = generation.router();
        let stats = self.supervisor.metrics().snapshot();
        let admission = self.supervisor.admission();
        let datagram = self.datagram_stats.as_ref().map(|s| s.snapshot());
        let dns_workers = self.dns_resolver.as_ref().map(|resolver| {
            let s = resolver.stats();
            DnsWorkersCapacity {
                tcp: worker_occupancy(s.tcp_workers()),
                udp: worker_occupancy(s.udp_workers()),
            }
        });
        let dns = self.dns_resolver.as_ref().map(|resolver| {
            let s = resolver.stats().snapshot();
            DnsSnapshot {
                hits: s.hits,
                stale_hits: s.stale_hits,
                misses: s.misses,
                upstream_calls: s.upstream_calls,
                upstream_errors: s.upstream_errors,
                rejects: s.rejects,
                as_is: s.as_is,
                failovers: s.failovers,
            }
        });
        let bpf = self
            .bpf_snapshot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let policy_hash = format_policy_hash(&generation.policy_hash());

        let udp = self
            .datagram_stats
            .as_ref()
            .zip(datagram)
            .map(|(counters, snap)| UdpCapacity {
                session_limit: counters.session_limit(),
                peak_sessions: snap.peak_sessions,
                workers: worker_occupancy(counters.workers()),
                worker_drops: snap.workers_full,
                session_drops: snap.sessions_full,
            });
        let capacity = CapacitySnapshot {
            process: process_capacity(),
            tcp: TcpCapacity {
                limit: admission.limit,
                peak: admission.peak,
                denied: admission.denied,
            },
            udp,
            dns: dns_workers,
            bpf_failures: bpf
                .as_ref()
                .map(daer_ebpf::telemetry::BpfCounters::capacity_failures),
        };

        let bpf_map = bpf.map(|counters| {
            let mut map = BTreeMap::new();
            for (key, value) in counters.nonzero() {
                map.insert(key.to_string(), value);
            }
            map
        });

        StatusSnapshot {
            schema: SNAPSHOT_SCHEMA,
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            sampled_at_ms: Some(super::now_ms()),
            snapshot_source: None,
            snapshot_age_ms: None,
            capacity: Some(capacity),
            event_suppressed: daer_observe::counters::suppressed(),
            run_id: self.ids.run_id().to_string(),
            pid: std::process::id(),
            uptime_secs: self.started.elapsed().as_secs(),
            generation: GenerationSnapshot {
                id: generation.id().to_string(),
                policy_hash,
                rules: generation.rules(),
                groups: generation.groups(),
                elections: generation.elections(),
                nodes: generation.nodes(),
                warnings: generation.warnings().to_vec(),
            },
            selection: Some(SelectionSnapshot {
                groups: router.groups().into_iter().map(convert_group).collect(),
                elections: router
                    .elections()
                    .into_iter()
                    .map(convert_election)
                    .collect(),
            }),
            datapath: DatapathSnapshot {
                attached: self.datapath.is_attached(),
                udp_reject: self.udp_reject,
                skipped: self.datapath.skipped.clone(),
                port: self.datapath_port,
                namespace: self.datapath_namespace.clone(),
            },
            flows: FlowsSnapshot {
                in_flight: self.supervisor.in_flight(),
                accepted: stats.accepted,
                rejected: stats.rejected,
                failed: stats.failed,
                exhausted: stats.exhausted,
                panicked: stats.panicked,
                to_upstream: stats.to_upstream,
                to_client: stats.to_client,
            },
            datagram: datagram.map(|s| DatagramSnapshot {
                to_upstream: s.to_upstream,
                to_client: s.to_client,
                sessions_opened: s.sessions_opened,
                active_sessions: s.active_sessions,
                dropped_full: s.dropped_full,
                dropped_policy: s.dropped_policy,
                reject_submitted: s.reject_submitted,
                reject_suppressed: s.reject_suppressed,
                reject_failed: s.reject_failed,
                dropped_failed: s.dropped_failed,
            }),
            dns,
            event_counters: daer_observe::counters::snapshot(),
            bpf: bpf_map,
        }
    }

    /// Captures a compact live metrics sample, computing rates from the previous tick.
    fn sample_metrics(
        &self,
        prev: Option<&(Instant, u64, u64, u64, u64)>,
    ) -> (MetricsSample, (Instant, u64, u64, u64, u64)) {
        let now = Instant::now();
        let generation = self.generations.current().id().to_string();
        let tcp = self.supervisor.metrics().snapshot();
        let udp = self
            .datagram_stats
            .as_ref()
            .map(|s| s.snapshot())
            .unwrap_or_default();
        let dns = self.dns_resolver.as_ref().map(|r| r.stats().snapshot());
        let proc = process_capacity();

        let (tcp_tx_bps, tcp_rx_bps, udp_tx_bps, udp_rx_bps) = match prev {
            Some((then, p_tcp_tx, p_tcp_rx, p_udp_tx, p_udp_rx)) => {
                let dt_ms = u64::try_from(now.duration_since(*then).as_millis()).unwrap_or(0);
                if dt_ms == 0 {
                    (0, 0, 0, 0)
                } else {
                    let rate = |cur: u64, old: u64| -> u64 {
                        cur.saturating_sub(old).saturating_mul(1_000) / dt_ms
                    };
                    (
                        rate(tcp.to_upstream, *p_tcp_tx),
                        rate(tcp.to_client, *p_tcp_rx),
                        rate(udp.to_upstream, *p_udp_tx),
                        rate(udp.to_client, *p_udp_rx),
                    )
                }
            }
            None => (0, 0, 0, 0),
        };

        let sample = MetricsSample {
            uptime_secs: self.started.elapsed().as_secs(),
            generation,
            tcp_in_flight: self.supervisor.in_flight(),
            tcp_accepted: tcp.accepted,
            tcp_failed: tcp.failed,
            tcp_to_upstream: tcp.to_upstream,
            tcp_to_client: tcp.to_client,
            tcp_tx_bps,
            tcp_rx_bps,
            udp_active_sessions: udp.active_sessions,
            udp_to_upstream: udp.to_upstream,
            udp_to_client: udp.to_client,
            udp_tx_bps,
            udp_rx_bps,
            dns_hits: dns.map(|d| d.hits),
            dns_misses: dns.map(|d| d.misses),
            dns_errors: dns.map(|d| d.upstream_errors),
            rss_kib: proc.rss_kib,
            fds: proc.fds,
        };
        let state = (
            now,
            tcp.to_upstream,
            tcp.to_client,
            udp.to_upstream,
            udp.to_client,
        );
        (sample, state)
    }

    async fn close_flows_by(
        &self,
        flow_id: Option<daer_observe::FlowId>,
        election: Option<&str>,
        node: Option<&str>,
        all: bool,
    ) -> usize {
        let (tcp_ids, udp_ids) = self.flows.matching_ids(flow_id, election, node, all);
        let tcp_closed = self.supervisor.close_flows(&tcp_ids);
        let udp_closed = match &self.datagram_stats {
            Some(stats) => stats.close_sessions(&udp_ids).await,
            None => 0,
        };
        tcp_closed + udp_closed
    }
}

/// Spawns one role-scoped IPC endpoint (`status` or `admin`) on an already-bound socket.
pub fn spawn_endpoint(
    bound: crate::local_rpc::Bound,
    endpoint: &'static str,
    scope: SocketScope,
    ctx: Arc<IpcContext>,
) -> Option<JoinHandle<()>> {
    let (std_listener, owner) = bound.into_parts();
    let listener = match std_listener
        .set_nonblocking(true)
        .and_then(|()| UnixListener::from_std(std_listener))
    {
        Ok(listener) => listener,
        Err(error) => {
            daer_observe::warn!(
                daer_observe::EventCode::LocalRpcFailed,
                endpoint,
                %error,
                "local socket initialization failed"
            );
            return None;
        }
    };
    Some(tokio::spawn(async move {
        let _owner = owner;
        serve_listener(listener, endpoint, scope, ctx).await;
    }))
}

async fn serve_listener(
    listener: UnixListener,
    endpoint: &'static str,
    scope: SocketScope,
    ctx: Arc<IpcContext>,
) {
    let rpc_permits = Arc::new(Semaphore::new(MAX_RPC_CLIENTS));
    let stream_permits = Arc::new(Semaphore::new(MAX_STREAM_CLIENTS));
    let mut connections = JoinSet::new();
    let mut shutdown = ctx.shutdown.clone();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                    return;
                }
            }
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = result && !error.is_cancelled() {
                    daer_observe::warn!(
                        daer_observe::EventCode::LocalRpcFailed,
                        endpoint,
                        %error,
                        "local request task failed"
                    );
                }
            }
            permit = Arc::clone(&rpc_permits).acquire_owned() => {
                let Ok(permit) = permit else { return; };
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            connections.abort_all();
                            while connections.join_next().await.is_some() {}
                            return;
                        }
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            let ctx = Arc::clone(&ctx);
                            let stream_permits = Arc::clone(&stream_permits);
                            connections.spawn(async move {
                                handle_connection(
                                    stream,
                                    endpoint,
                                    scope,
                                    ctx,
                                    permit,
                                    stream_permits,
                                ).await;
                            });
                        }
                        Err(error) => {
                            drop(permit);
                            daer_observe::warn!(
                                daer_observe::EventCode::LocalRpcFailed,
                                endpoint,
                                %error,
                                "local accept failed"
                            );
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    endpoint: &'static str,
    scope: SocketScope,
    ctx: Arc<IpcContext>,
    rpc_permit: OwnedSemaphorePermit,
    stream_permits: Arc<Semaphore>,
) {
    let peer = stream.peer_cred().ok();
    let peer_uid = peer.map_or(0, |cred| cred.uid());
    let peer_pid = peer.and_then(|cred| cred.pid()).unwrap_or(0);
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut handled_any = false;

    loop {
        let idle = if handled_any {
            PERSISTENT_IDLE_TIMEOUT
        } else {
            FIRST_REQUEST_READ_DEADLINE
        };
        let line = match tokio::time::timeout(idle, read_bounded_line(&mut reader)).await {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => return, // clean EOF
            Ok(Err(ReadLineError::TooLarge)) => {
                let resp = Response::err(
                    None,
                    Some(ctx.generations.current().id().to_string()),
                    ErrorBody::new(
                        ErrorCode::InvalidRequest,
                        format!("IPC request exceeds {MAX_REQUEST_BYTES} bytes"),
                    ),
                );
                let _ = write_ndjson(&mut writer, &resp, STANDARD_EXEC_DEADLINE).await;
                return;
            }
            Ok(Err(ReadLineError::Io)) => return,
            Err(_) => {
                if !handled_any {
                    daer_observe::warn!(
                        daer_observe::EventCode::LocalRpcTimeout,
                        endpoint,
                        "local request timed out"
                    );
                }
                return;
            }
        };
        handled_any = true;

        let generation_id = ctx.generations.current().id().to_string();
        let request = match decode_request_line(&line) {
            Ok(request) => request,
            Err(error) => {
                let resp = Response::err(
                    None,
                    Some(generation_id),
                    ErrorBody::new(ErrorCode::InvalidRequest, error.to_string()),
                );
                let _ = write_ndjson(&mut writer, &resp, STANDARD_EXEC_DEADLINE).await;
                return;
            }
        };
        let req_id = request.id.clone();

        let method = match request.resolve() {
            Ok(method) => method,
            Err(error) => {
                let resp = Response::err(req_id, Some(generation_id), error);
                if write_ndjson(&mut writer, &resp, STANDARD_EXEC_DEADLINE)
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
        };

        if !scope.allows(method) {
            daer_observe::warn!(
                daer_observe::EventCode::IpcWriteRejected,
                endpoint,
                method = method.as_str(),
                peer_uid,
                peer_pid,
                "mutating IPC method rejected on read-only socket"
            );
            let resp = Response::err(
                req_id,
                Some(generation_id),
                ErrorBody::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "method {:?} requires the writable admin socket",
                        method.as_str()
                    ),
                )
                .with_remediation("Connect to /run/daer/admin.sock for mutating commands."),
            );
            if write_ndjson(&mut writer, &resp, STANDARD_EXEC_DEADLINE)
                .await
                .is_err()
            {
                return;
            }
            continue;
        }

        if method.is_stream() {
            let Ok(stream_permit) = stream_permits.try_acquire_owned() else {
                let resp = Response::err(
                    req_id,
                    Some(generation_id),
                    ErrorBody::new(
                        ErrorCode::StreamLimitReached,
                        format!(
                            "maximum {MAX_STREAM_CLIENTS} concurrent streaming subscribers reached"
                        ),
                    ),
                );
                let _ = write_ndjson(&mut writer, &resp, STANDARD_EXEC_DEADLINE).await;
                return;
            };
            // Release unary RPC slot immediately so live dashboards never starve unary queries.
            drop(rpc_permit);
            let _stream_guard = stream_permit;
            match method {
                Method::SubscribeMetrics => {
                    serve_metrics_stream(writer, endpoint, req_id, request, ctx).await;
                }
                Method::SubscribeEvents => {
                    serve_events_stream(writer, endpoint, req_id, request, ctx).await;
                }
                _ => unreachable!("only subscribe.* methods are streams"),
            }
            return;
        }

        let exec_budget = if method.is_long_running() {
            LONG_EXEC_DEADLINE
        } else {
            STANDARD_EXEC_DEADLINE
        };
        let response = match tokio::time::timeout(
            exec_budget,
            dispatch_unary(&ctx, scope, method, request, peer_uid, peer_pid),
        )
        .await
        {
            Ok(response) => response,
            Err(_) => {
                daer_observe::warn!(
                    daer_observe::EventCode::LocalRpcTimeout,
                    endpoint,
                    "local request timed out"
                );
                Response::err(
                    req_id,
                    Some(ctx.generations.current().id().to_string()),
                    ErrorBody::new(
                        ErrorCode::Timeout,
                        format!("method {:?} exceeded execution deadline", method.as_str()),
                    ),
                )
            }
        };
        if write_ndjson(&mut writer, &response, STANDARD_EXEC_DEADLINE)
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn dispatch_unary(
    ctx: &Arc<IpcContext>,
    scope: SocketScope,
    method: Method,
    request: Request,
    peer_uid: u32,
    peer_pid: i32,
) -> Response {
    let id = request.id.clone();
    let generation = ctx.generations.current();
    let gen_id = Some(generation.id().to_string());
    let router = generation.router_arc();

    match method {
        Method::SystemInfo => {
            let methods = Method::ALL
                .iter()
                .copied()
                .filter(|m| scope.allows(*m))
                .collect();
            let info = SystemInfoResult {
                protocol_version: PROTOCOL_VERSION,
                daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                run_id: ctx.ids.run_id().to_string(),
                pid: std::process::id(),
                uptime_secs: ctx.started.elapsed().as_secs(),
                generation: generation.id().to_string(),
                socket_scope: scope,
                methods,
                config_path: ctx
                    .config_path
                    .as_ref()
                    .map(|path| path.display().to_string()),
            };
            Response::ok(id, gen_id, &info)
        }
        Method::StatusSnapshot => {
            let snapshot = ctx.build_snapshot();
            Response::ok(id, Some(snapshot.generation.id.clone()), &snapshot)
        }
        Method::NodesList => {
            let params: NodesListParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let sub_target = params
                .subscription
                .as_deref()
                .map(|s| s.strip_prefix('@').unwrap_or(s));
            let nodes: Vec<NodeView> = router
                .nodes()
                .into_iter()
                .filter(|n| {
                    sub_target.is_none_or(|want| {
                        daer_primitives::node_id::split_subscription_node(&n.node)
                            .is_some_and(|(sub, _)| sub == want)
                    })
                })
                .map(convert_node)
                .collect();
            Response::ok(id, gen_id, &NodesListResult { nodes })
        }
        Method::GroupsList => {
            let groups = router.groups().into_iter().map(convert_group).collect();
            Response::ok(id, gen_id, &GroupsListResult { groups })
        }
        Method::ElectionsList => {
            let params: ElectionsListParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let mut elections: Vec<ElectionView> = router
                .elections()
                .into_iter()
                .map(convert_election)
                .collect();
            if let Some(want) = params.election.as_deref() {
                elections.retain(|e| e.name == want);
                if elections.is_empty() {
                    return Response::err(
                        id,
                        gen_id,
                        ErrorBody::new(
                            ErrorCode::NotFound,
                            format!("election {want:?} is not declared"),
                        ),
                    );
                }
            }
            Response::ok(id, gen_id, &ElectionsListResult { elections })
        }
        Method::RulesList => {
            let report = router.rules_report();
            let result = RulesListResult {
                policy_hash: format_policy_hash(&generation.policy_hash()),
                kernel_deferral_reason: report.kernel_deferral_reason,
                rules: report
                    .rules
                    .into_iter()
                    .map(|r| RuleView {
                        index: r.index,
                        name: r.name,
                        text: r.text,
                        action: r.action,
                        kernel_offloaded: r.kernel_offloaded,
                        userspace_hits: r.userspace_hits,
                    })
                    .collect(),
                fallback: FallbackRuleView {
                    action: report.fallback_action,
                    userspace_hits: report.fallback_hits,
                },
            };
            Response::ok(id, gen_id, &result)
        }
        Method::AssetsStatus => {
            let assets = ctx
                .assets
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            Response::ok(id, gen_id, &assets)
        }
        Method::FlowsList => {
            let params: FlowsListParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let l4 = params.l4.map(|proto| match proto {
                FlowL4::Tcp => ControlFlowL4::Tcp,
                FlowL4::Udp => ControlFlowL4::Udp,
            });
            let (total, records) = ctx.flows.list(
                l4,
                params.election.as_deref(),
                params.node.as_deref(),
                params.limit,
            );
            let flows = records
                .into_iter()
                .map(|r| ActiveFlowView {
                    flow_id: r.flow_id.to_string(),
                    l4: match r.l4 {
                        ControlFlowL4::Tcp => FlowL4::Tcp,
                        ControlFlowL4::Udp => FlowL4::Udp,
                    },
                    generation: r.generation.to_string(),
                    source: r.source.to_string(),
                    destination: r.destination.to_string(),
                    domain: r.domain,
                    domain_source: r.domain_source.map(|s| s.as_str().to_owned()),
                    process: r.process,
                    rule: r.rule,
                    outbound: r.outbound,
                    node: r.node,
                    started_at_ms: r.started_at_ms,
                    to_upstream: r.to_upstream,
                    to_client: r.to_client,
                })
                .collect();
            Response::ok(id, gen_id, &FlowsListResult { total, flows })
        }
        Method::RouteExplain => {
            let params: RouteExplainParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let source = match params.source.as_deref() {
                Some(raw) => match raw.parse::<std::net::SocketAddr>() {
                    Ok(addr) => Some(addr),
                    Err(error) => {
                        return Response::err(
                            id,
                            gen_id,
                            ErrorBody::new(
                                ErrorCode::InvalidRequest,
                                format!("invalid source address {raw:?}: {error}"),
                            ),
                        );
                    }
                },
                None => None,
            };
            let flow =
                match crate::parse_route_target(&params.destination, None, source, params.domain) {
                    Ok(flow) => flow,
                    Err(error) => {
                        return Response::err(
                            id,
                            gen_id,
                            ErrorBody::new(ErrorCode::InvalidRequest, error.to_string()),
                        );
                    }
                };
            let transport = match params.protocol.unwrap_or(FlowL4::Tcp) {
                FlowL4::Tcp => daer_control::decide::FlowProtocol::Tcp,
                FlowL4::Udp => daer_control::decide::FlowProtocol::Udp,
            };
            let explanation = router.explain_flow(
                flow.source,
                flow.destination,
                flow.domain.as_deref(),
                transport,
            );
            let outcome = serde_json::to_value(explanation.outcome)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", explanation.outcome));
            let trace = params.include_trace.then(|| {
                explanation
                    .trace
                    .rules
                    .iter()
                    .map(|r| {
                        let outbound = router
                            .program()
                            .rules
                            .get(r.rule)
                            .map(|rule| rule.action.to_string())
                            .unwrap_or_default();
                        RouteTraceRuleView {
                            index: r.rule,
                            matched: r.fired,
                            outbound,
                            predicates: r
                                .predicates
                                .iter()
                                .map(|p| RoutePredicateView {
                                    text: p.predicate.clone(),
                                    matched: p.held(),
                                })
                                .collect(),
                        }
                    })
                    .collect()
            });
            let result = RouteExplainResult {
                transport: params.protocol.unwrap_or(FlowL4::Tcp),
                outcome,
                source: explanation.source.to_string(),
                destination: explanation.destination.to_string(),
                domain: flow.domain,
                rule_index: explanation.rule,
                rule_name: explanation.rule_name,
                rule_text: explanation.rule_text,
                outbound: explanation.outbound.name.to_string(),
                selected_node: explanation.selected.as_ref().map(|n| n.node.clone()),
                selected_protocol: explanation
                    .selected
                    .as_ref()
                    .map(|n| n.protocol.as_str().to_owned()),
                election_candidates: explanation.election_candidates,
                trace,
            };
            Response::ok(id, gen_id, &result)
        }
        Method::ElectionSet => {
            let params: ElectionSetParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let previous = router
                .node_identity(&params.election)
                .map_or_else(|| "none".to_owned(), |node| node.node);
            match router.elect(&params.election, &params.node) {
                Ok(()) => {
                    let closed_flows = if params.close_existing {
                        ctx.close_flows_by(None, Some(&params.election), None, false)
                            .await
                    } else {
                        0
                    };
                    daer_observe::info!(
                        daer_observe::EventCode::ElectionPinned,
                        election = %params.election,
                        node = %params.node,
                        previous = %previous,
                        peer_uid,
                        peer_pid,
                        generation = %generation.describe(),
                        persisted = true,
                        "election pinned"
                    );
                    Response::ok(
                        id,
                        gen_id,
                        &ElectionSetResult {
                            election: params.election,
                            node: params.node,
                            pinned: true,
                            closed_flows,
                        },
                    )
                }
                Err(message) => {
                    daer_observe::warn!(
                        daer_observe::EventCode::ElectionRejected,
                        election = %params.election,
                        node = %params.node,
                        error = %message,
                        peer_uid,
                        peer_pid,
                        "election change rejected"
                    );
                    Response::err(
                        id,
                        gen_id,
                        ErrorBody::new(ErrorCode::ElectionRejected, message),
                    )
                }
            }
        }
        Method::ElectionReset => {
            let params: ElectionResetParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let previous = router
                .node_identity(&params.election)
                .map_or_else(|| "none".to_owned(), |node| node.node);
            match router.reset_election(&params.election) {
                Ok(()) => {
                    let closed_flows = if params.close_existing {
                        ctx.close_flows_by(None, Some(&params.election), None, false)
                            .await
                    } else {
                        0
                    };
                    daer_observe::info!(
                        daer_observe::EventCode::ElectionReset,
                        election = %params.election,
                        previous = %previous,
                        peer_uid,
                        peer_pid,
                        generation = %generation.describe(),
                        persisted = true,
                        "election reset"
                    );
                    let effective = router.node_identity(&params.election).map(|node| node.node);
                    Response::ok(
                        id,
                        gen_id,
                        &ElectionResetResult {
                            election: params.election,
                            reset: true,
                            effective,
                            closed_flows,
                        },
                    )
                }
                Err(message) => {
                    daer_observe::warn!(
                        daer_observe::EventCode::ElectionRejected,
                        election = %params.election,
                        node = "none",
                        error = %message,
                        peer_uid,
                        peer_pid,
                        "election reset rejected"
                    );
                    Response::err(
                        id,
                        gen_id,
                        ErrorBody::new(ErrorCode::ElectionRejected, message),
                    )
                }
            }
        }
        Method::ElectionProbe => {
            let params: ElectionProbeParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            // Single-flight guard per election to prevent probe storms from noisy clients.
            {
                let mut active = ctx.probing.lock().await;
                if !active.insert(params.election.clone()) {
                    return Response::err(
                        id,
                        gen_id,
                        ErrorBody::new(
                            ErrorCode::ProbeInProgress,
                            format!(
                                "a probe for election {:?} is already running",
                                params.election
                            ),
                        ),
                    );
                }
            }
            let outcome = daer_control::probe_election_now(
                Arc::clone(&router),
                Arc::clone(&ctx.ids),
                &params.election,
                params.node.as_deref(),
            )
            .await;
            ctx.probing.lock().await.remove(&params.election);

            match outcome {
                Ok(report) => {
                    let probed = report.results.len();
                    let alive = report.results.iter().filter(|r| r.alive).count();
                    daer_observe::info!(
                        daer_observe::EventCode::IpcElectionProbed,
                        election = %report.election,
                        probed,
                        alive,
                        peer_uid,
                        peer_pid,
                        "election probed via admin socket"
                    );
                    let mode = match report.mode {
                        daer_config::ProbeMode::Server => "server",
                        daer_config::ProbeMode::Url => "url",
                    }
                    .to_owned();
                    let results = report
                        .results
                        .into_iter()
                        .map(|r| NodeProbeOutcome {
                            node: r.node,
                            alive: r.alive,
                            latency_us: r.latency_us,
                            error: r.error,
                        })
                        .collect();
                    Response::ok(
                        id,
                        gen_id,
                        &ElectionProbeResult {
                            election: report.election,
                            mode,
                            probed,
                            alive,
                            results,
                        },
                    )
                }
                Err(message) => {
                    Response::err(id, gen_id, ErrorBody::new(ErrorCode::ProbeFailed, message))
                }
            }
        }
        Method::FlowsClose => {
            let params: FlowsCloseParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            if !params.all
                && params.flow_id.is_none()
                && params.election.is_none()
                && params.node.is_none()
            {
                return Response::err(
                    id,
                    gen_id,
                    ErrorBody::new(
                        ErrorCode::InvalidRequest,
                        "flows.close requires flow_id, election, node, or all = true",
                    ),
                );
            }
            let flow_id = match params.flow_id.as_deref() {
                Some(raw) => match parse_flow_id(raw) {
                    Some(parsed) => Some(parsed),
                    None => {
                        return Response::err(
                            id,
                            gen_id,
                            ErrorBody::new(
                                ErrorCode::InvalidRequest,
                                format!("invalid flow_id {raw:?}"),
                            ),
                        );
                    }
                },
                None => None,
            };
            let closed = ctx
                .close_flows_by(
                    flow_id,
                    params.election.as_deref(),
                    params.node.as_deref(),
                    params.all,
                )
                .await;
            let selector = if params.all {
                "all".to_owned()
            } else {
                format!(
                    "flow_id={:?} election={:?} node={:?}",
                    params.flow_id, params.election, params.node
                )
            };
            daer_observe::info!(
                daer_observe::EventCode::IpcFlowsClosed,
                closed,
                peer_uid,
                peer_pid,
                selector = %selector,
                "active flows closed via admin socket"
            );
            Response::ok(id, gen_id, &FlowsCloseResult { closed })
        }
        Method::DaemonReload => {
            let params: DaemonReloadParams = match request.parse_params() {
                Ok(p) => p,
                Err(err) => return Response::err(id, gen_id, err),
            };
            let Some(tx) = &ctx.reload_tx else {
                return Response::err(
                    id,
                    gen_id,
                    ErrorBody::new(
                        ErrorCode::ReloadRejected,
                        "reload is not enabled for this daemon instance",
                    ),
                );
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            let command = ReloadCommand {
                scope: params.scope,
                peer_uid,
                peer_pid,
                reply: reply_tx,
            };
            if tx.try_send(command).is_err() {
                return Response::err(
                    id,
                    gen_id,
                    ErrorBody::new(
                        ErrorCode::ReloadInProgress,
                        "a reload is already in progress",
                    ),
                );
            }
            match reply_rx.await {
                Ok(Ok(report)) => Response::ok(id, Some(report.generation.clone()), &report),
                Ok(Err(error)) => {
                    Response::err(id, Some(ctx.generations.current().id().to_string()), error)
                }
                Err(_) => Response::err(
                    id,
                    Some(ctx.generations.current().id().to_string()),
                    ErrorBody::new(ErrorCode::Internal, "daemon reload channel closed"),
                ),
            }
        }
        Method::SubscribeMetrics | Method::SubscribeEvents => unreachable!("handled before unary"),
    }
}

async fn serve_metrics_stream(
    mut writer: tokio::net::unix::OwnedWriteHalf,
    endpoint: &'static str,
    id: Option<RequestId>,
    request: Request,
    ctx: Arc<IpcContext>,
) {
    let gen_id = Some(ctx.generations.current().id().to_string());
    let params: SubscribeMetricsParams = match request.parse_params() {
        Ok(p) => p,
        Err(err) => {
            let _ = write_ndjson(
                &mut writer,
                &Response::err(id, gen_id, err),
                STREAM_WRITE_DEADLINE,
            )
            .await;
            return;
        }
    };
    let interval_ms = params
        .interval_ms
        .unwrap_or(DEFAULT_METRICS_INTERVAL_MS)
        .clamp(MIN_METRICS_INTERVAL_MS, MAX_METRICS_INTERVAL_MS);

    let ack = Response::ok(
        id.clone(),
        gen_id,
        &SubscribeAck {
            subscribed: true,
            topic: "metrics".to_owned(),
            interval_ms: Some(interval_ms),
        },
    );
    if write_ndjson(&mut writer, &ack, STREAM_WRITE_DEADLINE)
        .await
        .is_err()
    {
        return;
    }

    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut shutdown = ctx.shutdown.clone();
    let mut seq = 0u64;
    let mut prev = None;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = ticker.tick() => {
                seq = seq.wrapping_add(1);
                let (sample, state) = ctx.sample_metrics(prev.as_ref());
                prev = Some(state);
                let Ok(frame) = StreamFrame::event(
                    id.clone(),
                    StreamEventKind::Metrics,
                    seq,
                    super::now_ms(),
                    &sample,
                ) else {
                    return;
                };
                if let Err(reason) = write_ndjson(&mut writer, &frame, STREAM_WRITE_DEADLINE).await {
                    if reason == WriteError::Timeout {
                        daer_observe::warn!(
                            daer_observe::EventCode::IpcStreamDropped,
                            endpoint,
                            topic = "metrics",
                            reason = "write_timeout",
                            "IPC streaming subscriber disconnected"
                        );
                    }
                    return;
                }
            }
        }
    }
}

async fn serve_events_stream(
    mut writer: tokio::net::unix::OwnedWriteHalf,
    endpoint: &'static str,
    id: Option<RequestId>,
    request: Request,
    ctx: Arc<IpcContext>,
) {
    let gen_id = Some(ctx.generations.current().id().to_string());
    let params: SubscribeEventsParams = match request.parse_params() {
        Ok(p) => p,
        Err(err) => {
            let _ = write_ndjson(
                &mut writer,
                &Response::err(id, gen_id, err),
                STREAM_WRITE_DEADLINE,
            )
            .await;
            return;
        }
    };
    let min_rank = match params.min_level.as_deref() {
        Some(raw) => {
            match level_rank(raw) {
                Some(rank) => rank,
                None => {
                    let _ = write_ndjson(
                    &mut writer,
                    &Response::err(
                        id,
                        gen_id,
                        ErrorBody::new(
                            ErrorCode::InvalidRequest,
                            format!("invalid min_level {raw:?}; expected trace|debug|info|warn|error"),
                        ),
                    ),
                    STREAM_WRITE_DEADLINE,
                )
                .await;
                    return;
                }
            }
        }
        None => 2, // info
    };

    let mut rx = ctx.events.subscribe();
    let ack = Response::ok(
        id.clone(),
        gen_id,
        &SubscribeAck {
            subscribed: true,
            topic: "events".to_owned(),
            interval_ms: None,
        },
    );
    if write_ndjson(&mut writer, &ack, STREAM_WRITE_DEADLINE)
        .await
        .is_err()
    {
        return;
    }

    let mut shutdown = ctx.shutdown.clone();
    let mut seq = 0u64;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            item = rx.recv() => match item {
                Ok(event) => {
                    if !matches_filter(&event, min_rank, &params.codes, params.flow_id.as_deref()) {
                        continue;
                    }
                    seq = seq.wrapping_add(1);
                    let Ok(frame) = StreamFrame::event(
                        id.clone(),
                        StreamEventKind::Log,
                        seq,
                        event.ts_ms,
                        event.as_ref(),
                    ) else {
                        continue;
                    };
                    if let Err(reason) = write_ndjson(&mut writer, &frame, STREAM_WRITE_DEADLINE).await {
                        if reason == WriteError::Timeout {
                            daer_observe::warn!(
                                daer_observe::EventCode::IpcStreamDropped,
                                endpoint,
                                topic = "events",
                                reason = "write_timeout",
                                "IPC streaming subscriber disconnected"
                            );
                        }
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    let frame = StreamFrame::lagged(id.clone(), skipped, super::now_ms());
                    if write_ndjson(&mut writer, &frame, STREAM_WRITE_DEADLINE).await.is_err() {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    }
}

#[derive(Debug)]
enum ReadLineError {
    TooLarge,
    Io,
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, ReadLineError> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| ReadLineError::Io)?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > MAX_REQUEST_BYTES {
                return Err(ReadLineError::TooLarge);
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let len = available.len();
        if out.len() + len > MAX_REQUEST_BYTES {
            return Err(ReadLineError::TooLarge);
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WriteError {
    Timeout,
    Io,
}

async fn write_ndjson<T: serde::Serialize>(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    value: &T,
    timeout: Duration,
) -> Result<(), WriteError> {
    let bytes = encode_line(value).map_err(|_| WriteError::Io)?;
    match tokio::time::timeout(timeout, async {
        writer.write_all(&bytes).await?;
        writer.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(WriteError::Io),
        Err(_) => Err(WriteError::Timeout),
    }
}

fn parse_flow_id(raw: &str) -> Option<daer_observe::FlowId> {
    let hex = raw.strip_prefix('f').unwrap_or(raw);
    u64::from_str_radix(hex, 16)
        .ok()
        .map(daer_observe::FlowId::new)
}

fn format_policy_hash(bytes: &[u8; 32]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

fn worker_occupancy(load: daer_observe::capacity::Occupancy) -> WorkerOccupancy {
    WorkerOccupancy {
        current: load.current,
        peak: load.peak,
        limit: load.limit,
        saturations: u64::try_from(load.saturations).unwrap_or(u64::MAX),
    }
}

/// Linux procfs is optional for diagnostics. An unreadable metric is unknown, never zero.
fn process_capacity() -> ProcessCapacity {
    let rss_kib = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        });
    let fds = std::fs::read_dir("/proc/self/fd")
        .ok()
        .and_then(|mut entries| {
            entries
                .try_fold(0usize, |count, entry| entry.ok().map(|_| count + 1))?
                .checked_sub(1)
        });
    ProcessCapacity { rss_kib, fds }
}

fn convert_health(health: ElectionHealth) -> ElectionHealthView {
    ElectionHealthView {
        alive: health.alive,
        latency_us: health.latency_us,
        in_cooldown: health.in_cooldown,
        probed: health.probed,
    }
}

fn convert_node(node: NodeIdentity) -> NodeView {
    NodeView {
        group: node.group,
        election: node.election,
        node: node.node,
        protocol: node.protocol.as_str().to_owned(),
        security: serde_json::to_value(&node.security).unwrap_or(serde_json::Value::Null),
        udp: node.udp,
        subscription_name: node.subscription_name,
        detour: node.detour,
        elected_by: node.elected_by,
        elections: node.elections,
        health: node.health.map(convert_health),
    }
}

fn convert_group(group: GroupIdentity) -> GroupView {
    GroupView {
        name: group.name,
        candidates: group.candidates,
        elections: group.elections,
    }
}

fn convert_election(election: ElectionIdentity) -> ElectionView {
    ElectionView {
        name: election.name,
        input: election.input,
        kind: serde_json::to_value(election.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{:?}", election.kind)),
        probe: election.probe.and_then(|p| serde_json::to_value(p).ok()),
        candidates: election.candidates,
        default: election.default,
        pinned: election.pinned,
        effective: election.effective,
        health: election.health.map(convert_health),
        candidate_list: election
            .candidate_list
            .into_iter()
            .map(|c| ElectionCandidateView {
                node: c.node,
                protocol: c.protocol.as_str().to_owned(),
                udp: c.udp,
                subscription_name: c.subscription_name,
                is_default: c.is_default,
                is_pinned: c.is_pinned,
                is_effective: c.is_effective,
                health: c.health.map(convert_health),
            })
            .collect(),
    }
}
