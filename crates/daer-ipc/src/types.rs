// SPDX-License-Identifier: AGPL-3.0-only

//! Typed method parameters, responses, snapshots, and stream payloads for `daer-ipc` v1.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::wire::{Method, SocketScope};
#[cfg(feature = "schema")]
use crate::wire::{Request, Response, StreamFrame};

/// Root container used solely for JSON Schema export (`feature = "schema"`).
#[cfg(feature = "schema")]
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContractSchemaRoot {
    pub request: Request,
    pub response: Response,
    pub stream_frame: StreamFrame,
    pub system_info: SystemInfoResult,
    pub status_snapshot: StatusSnapshot,
    pub nodes_list: NodesListResult,
    pub groups_list: GroupsListResult,
    pub elections_list: ElectionsListResult,
    pub rules_list: RulesListResult,
    pub assets_status: AssetsStatusResult,
    pub flows_list: FlowsListResult,
    pub route_explain: RouteExplainResult,
    pub metrics_sample: MetricsSample,
    pub election_set: ElectionSetResult,
    pub election_reset: ElectionResetResult,
    pub election_probe: ElectionProbeResult,
    pub flows_close: FlowsCloseResult,
    pub daemon_reload: DaemonReloadResult,
}

// ---------------------------------------------------------------------------
// system.info
// ---------------------------------------------------------------------------

/// Handshake and capability discovery response for `system.info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SystemInfoResult {
    pub protocol_version: u32,
    pub daemon_version: String,
    pub run_id: String,
    pub pid: u32,
    pub uptime_secs: u64,
    pub generation: String,
    pub socket_scope: SocketScope,
    pub methods: Vec<Method>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
}

// ---------------------------------------------------------------------------
// status.snapshot (schema = 1, additive)
// ---------------------------------------------------------------------------

/// Complete point-in-time runtime snapshot returned by `status.snapshot` and
/// written to `/run/daer/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StatusSnapshot {
    pub schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub sampled_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<CapacitySnapshot>,
    #[serde(default)]
    pub event_suppressed: BTreeMap<String, u64>,
    pub run_id: String,
    pub pid: u32,
    pub uptime_secs: u64,
    pub generation: GenerationSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SelectionSnapshot>,
    pub datapath: DatapathSnapshot,
    pub flows: FlowsSnapshot,
    #[serde(default)]
    pub datagram: Option<DatagramSnapshot>,
    #[serde(default)]
    pub dns: Option<DnsSnapshot>,
    #[serde(default)]
    pub event_counters: BTreeMap<String, u64>,
    #[serde(default)]
    pub bpf: Option<BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CapacitySnapshot {
    pub process: ProcessCapacity,
    pub tcp: TcpCapacity,
    pub udp: Option<UdpCapacity>,
    pub dns: Option<DnsWorkersCapacity>,
    pub bpf_failures: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProcessCapacity {
    pub rss_kib: Option<u64>,
    pub fds: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TcpCapacity {
    pub limit: usize,
    pub peak: usize,
    pub denied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UdpCapacity {
    pub session_limit: Option<usize>,
    pub peak_sessions: u64,
    pub workers: WorkerOccupancy,
    pub worker_drops: u64,
    pub session_drops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DnsWorkersCapacity {
    pub tcp: WorkerOccupancy,
    pub udp: WorkerOccupancy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WorkerOccupancy {
    pub current: usize,
    pub peak: usize,
    pub limit: usize,
    pub saturations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GenerationSnapshot {
    pub id: String,
    pub policy_hash: String,
    pub rules: usize,
    pub groups: usize,
    #[serde(default)]
    pub elections: usize,
    pub nodes: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SelectionSnapshot {
    pub groups: Vec<GroupView>,
    pub elections: Vec<ElectionView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DatapathSnapshot {
    pub attached: bool,
    #[serde(default)]
    pub udp_reject: bool,
    #[serde(default)]
    pub skipped: Vec<String>,
    pub port: u16,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowsSnapshot {
    pub in_flight: usize,
    pub accepted: u64,
    pub rejected: u64,
    pub failed: u64,
    pub exhausted: u64,
    pub panicked: u64,
    /// Cumulative TCP bytes transferred from clients to upstreams.
    #[serde(default)]
    pub to_upstream: u64,
    /// Cumulative TCP bytes transferred from upstreams to clients.
    #[serde(default)]
    pub to_client: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DatagramSnapshot {
    pub to_upstream: u64,
    pub to_client: u64,
    pub sessions_opened: u64,
    #[serde(default)]
    pub active_sessions: u64,
    pub dropped_full: u64,
    #[serde(default)]
    pub dropped_policy: u64,
    #[serde(default)]
    pub reject_submitted: u64,
    #[serde(default)]
    pub reject_suppressed: u64,
    #[serde(default)]
    pub reject_failed: u64,
    pub dropped_failed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DnsSnapshot {
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    #[serde(default)]
    pub upstream_calls: u64,
    pub upstream_errors: u64,
    #[serde(default)]
    pub rejects: u64,
    #[serde(default)]
    pub as_is: u64,
    #[serde(default)]
    pub failovers: u64,
}

// ---------------------------------------------------------------------------
// Inventory: nodes.list / groups.list / elections.list
// ---------------------------------------------------------------------------

/// Cached liveness and latency of a node candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionHealthView {
    pub alive: bool,
    pub latency_us: Option<u64>,
    #[serde(default)]
    pub in_cooldown: bool,
    #[serde(default)]
    pub probed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NodesListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodesListResult {
    pub nodes: Vec<NodeView>,
}

/// One configured or subscription-imported outbound node (credential-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeView {
    pub group: String,
    #[serde(default)]
    pub election: String,
    pub node: String,
    pub protocol: String,
    pub security: Value,
    pub udp: bool,
    pub subscription_name: String,
    pub detour: Option<String>,
    pub elected_by: Option<String>,
    /// Elections in which this node is a candidate.
    #[serde(default)]
    pub elections: Vec<String>,
    /// Best/freshest measured health across elections referencing this node.
    pub health: Option<ElectionHealthView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupsListResult {
    pub groups: Vec<GroupView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupView {
    pub name: String,
    pub candidates: Vec<String>,
    pub elections: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ElectionsListParams {
    /// Optional single election name filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionsListResult {
    pub elections: Vec<ElectionView>,
}

/// One routing election and the full ordered state of every candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionView {
    pub name: String,
    /// `group:<name>` or `node:<name>`.
    pub input: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Value>,
    pub candidates: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    pub pinned: Option<String>,
    pub effective: Option<String>,
    pub health: Option<ElectionHealthView>,
    /// Ordered candidate pool with per-election measured health and selection flags.
    #[serde(default)]
    pub candidate_list: Vec<ElectionCandidateView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionCandidateView {
    pub node: String,
    pub protocol: String,
    pub udp: bool,
    pub subscription_name: String,
    pub is_default: bool,
    pub is_pinned: bool,
    pub is_effective: bool,
    pub health: Option<ElectionHealthView>,
}

// ---------------------------------------------------------------------------
// rules.list
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RulesListResult {
    pub policy_hash: String,
    pub kernel_deferral_reason: Option<String>,
    pub rules: Vec<RuleView>,
    pub fallback: FallbackRuleView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleView {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub text: String,
    pub action: String,
    pub kernel_offloaded: bool,
    /// Flows matched by this rule in userspace since generation creation.
    /// Kernel-offloaded flows bypass userspace and are not included in this counter.
    pub userspace_hits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FallbackRuleView {
    pub action: String,
    pub userspace_hits: u64,
}

// ---------------------------------------------------------------------------
// assets.status (subscriptions + rule providers; zero secrets/URLs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssetsStatusResult {
    pub subscriptions: Vec<SubscriptionStatusView>,
    pub rule_providers: Vec<RuleProviderStatusView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubscriptionStatusView {
    pub name: String,
    pub source: String,
    pub accepted: usize,
    pub unsupported: usize,
    pub rejected: usize,
    pub refreshed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RuleProviderStatusView {
    pub name: String,
    pub kind: String,
    pub format: String,
    pub interval_secs: Option<u64>,
    pub domain_count: usize,
    pub ip_count: usize,
    pub source: String,
    pub refreshed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

// ---------------------------------------------------------------------------
// flows.list / flows.close
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FlowL4 {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FlowsListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l4: Option<FlowL4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowsListResult {
    pub total: usize,
    pub flows: Vec<ActiveFlowView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActiveFlowView {
    pub flow_id: String,
    pub l4: FlowL4,
    pub generation: String,
    pub source: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    pub rule: String,
    pub outbound: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub started_at_ms: u64,
    pub to_upstream: u64,
    pub to_client: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FlowsCloseParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FlowsCloseResult {
    pub closed: usize,
}

// ---------------------------------------------------------------------------
// route.explain
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RouteExplainParams {
    /// Target domain, IP, or `ip:port` (or `domain:port`).
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub protocol: Option<FlowL4>,
    #[serde(default)]
    pub include_trace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RouteExplainResult {
    pub transport: FlowL4,
    pub outcome: String,
    pub source: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub rule_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    pub rule_text: String,
    pub outbound: String,
    pub selected_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election_candidates: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<Vec<RouteTraceRuleView>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RouteTraceRuleView {
    pub index: usize,
    pub matched: bool,
    pub outbound: String,
    pub predicates: Vec<RoutePredicateView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoutePredicateView {
    pub text: String,
    pub matched: bool,
}

// ---------------------------------------------------------------------------
// subscribe.metrics / subscribe.events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SubscribeMetricsParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SubscribeEventsParams {
    /// Minimum severity: `"trace"`, `"debug"`, `"info"`, `"warn"`, or `"error"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<String>,
    /// Optional event-code prefix/exact filter list (e.g. `["flow.", "election."]`).
    #[serde(default)]
    pub codes: Vec<String>,
    /// Optional exact `flow_id` correlation filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SubscribeAck {
    pub subscribed: bool,
    pub topic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
}

/// Compact real-time telemetry sample pushed by `subscribe.metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MetricsSample {
    pub uptime_secs: u64,
    pub generation: String,
    pub tcp_in_flight: usize,
    pub tcp_accepted: u64,
    pub tcp_failed: u64,
    pub tcp_to_upstream: u64,
    pub tcp_to_client: u64,
    pub tcp_tx_bps: u64,
    pub tcp_rx_bps: u64,
    pub udp_active_sessions: u64,
    pub udp_to_upstream: u64,
    pub udp_to_client: u64,
    pub udp_tx_bps: u64,
    pub udp_rx_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_hits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_misses: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_errors: Option<u64>,
    pub rss_kib: Option<u64>,
    pub fds: Option<usize>,
}

// ---------------------------------------------------------------------------
// Control mutations: election.set / election.reset / election.probe / daemon.reload
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ElectionSetParams {
    pub election: String,
    pub node: String,
    #[serde(default)]
    pub close_existing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionSetResult {
    pub election: String,
    pub node: String,
    pub pinned: bool,
    pub closed_flows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ElectionResetParams {
    pub election: String,
    #[serde(default)]
    pub close_existing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionResetResult {
    pub election: String,
    pub reset: bool,
    pub effective: Option<String>,
    pub closed_flows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ElectionProbeParams {
    pub election: String,
    /// Optional single candidate node name inside `election`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElectionProbeResult {
    pub election: String,
    pub mode: String,
    pub probed: usize,
    pub alive: usize,
    pub results: Vec<NodeProbeOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeProbeOutcome {
    pub node: String,
    pub alive: bool,
    pub latency_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReloadScope {
    #[default]
    All,
    RuleProviders,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DaemonReloadParams {
    #[serde(default)]
    pub scope: ReloadScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DaemonReloadResult {
    pub scope: ReloadScope,
    pub reloaded: bool,
    pub previous: String,
    pub generation: String,
    pub routing_changed: bool,
    pub build_time_ms: u64,
    pub rules: usize,
    pub groups: usize,
    pub elections: usize,
    pub nodes: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
}
