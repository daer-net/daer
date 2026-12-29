// SPDX-License-Identifier: AGPL-3.0-only

//! CLI client for `daer elect` over the unified NDJSON v1 IPC plane (ADR-0047, ADR-0068).

use daer_ipc::{
    ElectionResetParams, ElectionResetResult, ElectionSetParams, ElectionSetResult, ElectionView,
    ElectionsListParams, ElectionsListResult, Method, Request,
};
use serde_json::{Value, json};

/// Pins an election to a node via `/run/daer/admin.sock`.
pub async fn elect(election: &str, node: &str) -> anyhow::Result<Value> {
    let request = Request::with_params(
        Method::ElectionSet,
        &ElectionSetParams {
            election: election.to_owned(),
            node: node.to_owned(),
            close_existing: false,
        },
    )?;
    let result: ElectionSetResult = crate::ipc::client::call_admin(&request).await?;
    Ok(serde_json::to_value(result)?)
}

/// Clears an election's runtime override via `/run/daer/admin.sock`.
pub async fn reset(election: &str) -> anyhow::Result<Value> {
    let request = Request::with_params(
        Method::ElectionReset,
        &ElectionResetParams {
            election: election.to_owned(),
            close_existing: false,
        },
    )?;
    let result: ElectionResetResult = crate::ipc::client::call_admin(&request).await?;
    Ok(serde_json::to_value(result)?)
}

/// Lists all live elections when `daer elect` is invoked without arguments.
pub async fn list_elections(json_out: bool) -> anyhow::Result<()> {
    let request = Request::new(Method::ElectionsList);
    let result: ElectionsListResult = crate::ipc::client::call_admin(&request).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }
    let style = crate::table::Style::detect();
    let mut table = crate::table::Table::new([
        "ELECTION",
        "INPUT",
        "TYPE",
        "CANDS",
        "MODE",
        "EFFECTIVE",
        "HEALTH",
    ])
    .with_align([
        crate::table::Align::Left,
        crate::table::Align::Left,
        crate::table::Align::Left,
        crate::table::Align::Right,
        crate::table::Align::Left,
        crate::table::Align::Left,
        crate::table::Align::Left,
    ]);
    if result.elections.is_empty() {
        println!("no live elections");
        return Ok(());
    }
    for entry in &result.elections {
        let health_val = entry
            .health
            .as_ref()
            .and_then(|h| serde_json::to_value(h).ok());
        let mode = crate::status::election_mode_badge(
            &entry.kind,
            entry.pinned.as_deref(),
            entry.default.as_deref(),
            entry.effective.as_deref(),
            style,
        );
        table.push_row([
            style.bold(&entry.name),
            entry.input.clone(),
            entry.kind.clone(),
            entry.candidates.to_string(),
            mode,
            entry.effective.clone().unwrap_or_else(|| "-".to_owned()),
            crate::status::styled_health_text(health_val.as_ref(), style),
        ]);
    }
    print!("{}", table.render(style));
    println!(
        "{}",
        style.dim(
            "Hint: run `daer elect <ELECTION>` to list candidates, or `daer elect <ELECTION> <NODE|#>` to pin."
        )
    );
    Ok(())
}

/// Fetches one election (including its ordered `candidate_list` and live per-candidate
/// health) in a single atomic IPC request.
async fn fetch_election(election_name: &str) -> anyhow::Result<ElectionView> {
    let request = Request::with_params(
        Method::ElectionsList,
        &ElectionsListParams {
            election: Some(election_name.to_owned()),
        },
    )?;
    let result: ElectionsListResult = crate::ipc::client::call_admin(&request).await?;
    result
        .elections
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("election {election_name:?} is not declared"))
}

/// Lists all candidate nodes of one election (`daer elect <ELECTION>`).
pub async fn list_candidates(election_name: &str, json_out: bool) -> anyhow::Result<()> {
    let election = fetch_election(election_name).await?;
    let kind = election.kind.as_str();
    let pinned = election.pinned.as_deref();
    let default_node = election.default.as_deref();
    let effective = election.effective.as_deref();

    if json_out {
        let items: Vec<Value> = election
            .candidate_list
            .iter()
            .enumerate()
            .map(|(idx, candidate)| {
                json!({
                    "index": idx + 1,
                    "node": candidate.node,
                    "protocol": candidate.protocol,
                    "default": candidate.is_default,
                    "pinned": candidate.is_pinned,
                    "effective": candidate.is_effective,
                    "health": candidate.health,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "election": election_name,
                "kind": kind,
                "default": default_node,
                "pinned": pinned,
                "effective": effective,
                "candidates": items,
            }))?
        );
        return Ok(());
    }

    let style = crate::table::Style::detect();
    let mode_badge = match (kind, pinned, default_node) {
        ("manual", Some(node), _) => style.yellow(&format!("★ cached -> {node}")),
        ("manual", None, Some(def)) if effective == Some(def) => {
            style.cyan(&format!("● default -> {def}"))
        }
        ("manual", None, Some(def)) => style.yellow(&format!(
            "⚠ default {def} missing; fallback -> {}",
            effective.unwrap_or("-")
        )),
        ("manual", None, None) => {
            style.dim(&format!("manual (first -> {})", effective.unwrap_or("-")))
        }
        (_, Some(node), _) => style.yellow(&format!("★ override -> {node}")),
        (_, None, _) => style.dim(&format!("auto ({kind})")),
    };
    println!(
        "{} {}  {}",
        style.bold("election:"),
        style.bold_cyan(election_name),
        mode_badge
    );
    if election.candidate_list.is_empty() {
        println!("  (no candidate nodes)");
        return Ok(());
    }
    println!();

    let mut table = crate::table::Table::new(["#", "NODE", "SUB", "PROTO", "HEALTH", "STATE"])
        .with_align([
            crate::table::Align::Right,
            crate::table::Align::Left,
            crate::table::Align::Left,
            crate::table::Align::Left,
            crate::table::Align::Left,
            crate::table::Align::Left,
        ]);

    for (idx, candidate) in election.candidate_list.iter().enumerate() {
        let (sub, short_name) =
            match daer_primitives::node_id::split_subscription_node(&candidate.node) {
                Some((s, rest)) => (format!("@{s}"), rest.to_owned()),
                None => ("-".to_owned(), candidate.node.clone()),
            };
        let state = if candidate.is_pinned {
            let label = if kind == "manual" {
                "★ cached"
            } else {
                "★ override"
            };
            if candidate.is_default {
                style.yellow(&format!("{label} (default)"))
            } else {
                style.yellow(label)
            }
        } else if candidate.is_effective {
            if candidate.is_default {
                style.green("● active (default)")
            } else {
                style.green("● active")
            }
        } else if candidate.is_default {
            style.dim("default")
        } else {
            String::new()
        };
        let health_val = candidate
            .health
            .as_ref()
            .and_then(|h| serde_json::to_value(h).ok());
        table.push_row([
            (idx + 1).to_string(),
            short_name,
            sub,
            candidate.protocol.clone(),
            crate::status::styled_health_text(health_val.as_ref(), style),
            state,
        ]);
    }
    print!("{}", table.render(style));
    let reset_desc = if kind == "manual" { "default" } else { "auto" };
    println!(
        "{}",
        style.dim(&format!(
            "Hint: select with `daer elect {election_name} <#|NODE>`, benchmark with `daer probe election {election_name} --sort`, or reset to {reset_desc} with `daer elect {election_name} --reset`."
        ))
    );
    Ok(())
}

/// Resolves a user-supplied selector (exact name, 1-based index, unambiguous slug after `@sub:`,
/// or unique case-insensitive substring) against an election's candidate list.
pub(crate) fn resolve_candidate_selector(
    selector: &str,
    candidates: &[String],
) -> anyhow::Result<String> {
    match daer_primitives::node_id::resolve_selector(selector, candidates, true) {
        Ok(idx) => Ok(candidates[idx].clone()),
        Err(daer_primitives::node_id::SelectorError::NotFound) => anyhow::bail!(
            "node {selector:?} did not match any candidate; run `daer elect <ELECTION>` to list candidates"
        ),
        Err(daer_primitives::node_id::SelectorError::Ambiguous(matches)) => {
            let preview: Vec<&str> = matches.iter().take(8).map(String::as_str).collect();
            anyhow::bail!(
                "selector {selector:?} is ambiguous ({} matches): {}",
                matches.len(),
                preview.join(", ")
            )
        }
    }
}

/// Resolves `selector` against the live election's candidates and pins the election.
pub async fn elect_smart(election_name: &str, selector: &str) -> anyhow::Result<Value> {
    let election = fetch_election(election_name).await?;
    let candidates: Vec<String> = election
        .candidate_list
        .into_iter()
        .map(|c| c.node)
        .collect();
    let resolved = resolve_candidate_selector(selector, &candidates)?;
    elect(election_name, &resolved).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};

    use daer_ipc::{
        AssetsStatusResult, DaemonReloadParams, DaemonReloadResult, ElectionProbeParams,
        ElectionProbeResult, ErrorCode, FlowL4, FlowsCloseParams, FlowsCloseResult,
        FlowsListParams, FlowsListResult, MetricsSample, NodesListResult, ReloadScope,
        RouteExplainParams, RouteExplainResult, RulesListResult, SocketScope, StatusSnapshot,
        StreamEventKind, SubscribeEventsParams, SubscribeMetricsParams, SystemInfoResult,
    };

    fn test_context(
        config_toml: &str,
        state_file: PathBuf,
        reload_tx: Option<tokio::sync::mpsc::Sender<crate::ipc::server::ReloadCommand>>,
    ) -> (
        Arc<crate::ipc::server::IpcContext>,
        Arc<daer_control::ElectionOverrides>,
        tokio::sync::watch::Sender<bool>,
    ) {
        let config = daer_config::toml_config::load_str(config_toml).expect("config loads");
        let overrides = Arc::new(daer_control::ElectionOverrides::load(Some(state_file)));
        let flows = Arc::new(daer_control::ActiveFlowRegistry::new());
        let options = daer_control::RouterOptions::default()
            .with_overrides(Arc::clone(&overrides))
            .with_flow_registry(Some(Arc::clone(&flows)));
        let generations =
            Arc::new(daer_control::Generations::new(&config, &options).expect("generation builds"));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let ctx = Arc::new(crate::ipc::server::IpcContext::new(
            generations,
            Arc::new(daer_observe::Ids::new()),
            daer_relay::Supervisor::new(),
            flows,
            None,
            None,
            Arc::new(Mutex::new(None)),
            daer_control::DatapathStatus::default(),
            0,
            None,
            false,
            Some(PathBuf::from("/etc/daer/config.toml")),
            Instant::now(),
            Arc::new(RwLock::new(AssetsStatusResult {
                subscriptions: Vec::new(),
                rule_providers: Vec::new(),
            })),
            crate::ipc::events::EventBus::new(),
            reload_tx,
            shutdown_rx,
        ));
        (ctx, overrides, shutdown_tx)
    }

    #[test]
    fn delegation_survives_snapshot_refresh_and_isolates_read_vs_admin_groups() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = test_support::Scratch::new("ipc-delegation");
        let runtime = dir.path();
        let admin = runtime.join("admin.sock");
        let status = runtime.join("status.sock");
        let state = runtime.join("state.json");
        let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        let gid = runtime.metadata().unwrap().gid();

        crate::private_fs::ensure_dir(runtime).unwrap();
        let _admin = crate::local_rpc::bind_private(&admin).unwrap();
        let _status = crate::local_rpc::bind_private(&status).unwrap();
        assert_eq!(
            (mode(runtime), mode(&admin), mode(&status)),
            (0o700, 0o600, 0o600)
        );

        // Admin-only delegation keeps status.sock 0600 and directory 0710.
        crate::ipc::apply_delegation(
            Some(runtime),
            Some((&status, None)),
            Some((&admin, Some(gid))),
        )
        .unwrap();
        for data in [b"1", b"2"] {
            crate::private_fs::write_atomic(&state, data).unwrap();
            assert_eq!((mode(runtime), mode(&admin)), (0o710, 0o660));
            assert_eq!((mode(&state), mode(&status)), (0o600, 0o600));
        }

        // Distinct groups grant search-only 0711 on dir while private files stay 0600.
        let other_gid = if gid == 0 { 1 } else { 0 };
        // Without CAP_CHOWN we can only chown to our own gid, so exercise equal-gid delegation
        // on both sockets cleanly here: both become 0660 and dir stays 0710.
        let _ = other_gid;
        crate::ipc::apply_delegation(
            Some(runtime),
            Some((&status, Some(gid))),
            Some((&admin, Some(gid))),
        )
        .unwrap();
        assert_eq!(
            (mode(runtime), mode(&status), mode(&admin)),
            (0o710, 0o660, 0o660)
        );
        assert_eq!(mode(&state), 0o600);
    }

    #[tokio::test]
    async fn unified_ipc_enforces_read_only_vs_admin_and_serves_full_panel_surface() {
        let dir = test_support::Scratch::new("ipc-surface");
        let status_sock = dir.path().join("status.sock");
        let admin_sock = dir.path().join("admin.sock");
        let election_state = dir.path().join("elections.json");

        let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(1);
        let config_toml = "\
schema = 6
[[node]]
name = \"n1\"
type = \"socks5\"
server = \"127.0.0.1\"
port = 1080
[[node]]
name = \"n2\"
type = \"socks5\"
server = \"127.0.0.1\"
port = 1081
[[group]]
name = \"pool\"
[[election]]
name = \"proxy\"
group = \"pool\"
type = \"random\"
[[routing.rule]]
name = \"example-rule\"
match = \"domain(example.com)\"
action = \"proxy\"
[routing]
default = \"proxy\"
[routing.sniff]
enabled = true
timeout = \"100ms\"
";
        let (ctx, overrides, shutdown_tx) =
            test_context(config_toml, election_state.clone(), Some(reload_tx));

        // Seed per-candidate health on BOTH candidates (including non-effective) to verify
        // full candidate visibility in `nodes.list` and `elections.list`.
        {
            let router = ctx.generations.current().router_arc();
            let dialers: Vec<_> = router.probe_targets_for_election("proxy", None).unwrap().1;
            router
                .record(
                    "proxy",
                    dialers[0].dialer,
                    true,
                    Some(daer_config::TimeSpan::from_millis(12)),
                )
                .unwrap();
            router
                .record(
                    "proxy",
                    dialers[1].dialer,
                    true,
                    Some(daer_config::TimeSpan::from_millis(45)),
                )
                .unwrap();
        }

        let bound_status = crate::local_rpc::bind_private(&status_sock).unwrap();
        let bound_admin = crate::local_rpc::bind_private(&admin_sock).unwrap();
        let status_task = crate::ipc::server::spawn_endpoint(
            bound_status,
            "status",
            SocketScope::Read,
            Arc::clone(&ctx),
        )
        .unwrap();
        let admin_task = crate::ipc::server::spawn_endpoint(
            bound_admin,
            "admin",
            SocketScope::Admin,
            Arc::clone(&ctx),
        )
        .unwrap();

        // 1. Handshake on both sockets confirms distinct scopes.
        let read_info: SystemInfoResult =
            crate::ipc::client::call_on(&status_sock, &Request::new(Method::SystemInfo))
                .await
                .unwrap();
        assert_eq!(read_info.socket_scope, SocketScope::Read);
        assert!(!read_info.methods.contains(&Method::ElectionSet));

        let admin_info: SystemInfoResult =
            crate::ipc::client::call_on(&admin_sock, &Request::new(Method::SystemInfo))
                .await
                .unwrap();
        assert_eq!(admin_info.socket_scope, SocketScope::Admin);
        assert!(admin_info.methods.contains(&Method::ElectionSet));
        assert!(admin_info.methods.contains(&Method::DaemonReload));

        // 2. Falsifier: read-only socket MUST reject every mutating method with permission_denied.
        for write_req in [
            Request::with_params(
                Method::ElectionSet,
                &ElectionSetParams {
                    election: "proxy".to_owned(),
                    node: "n2".to_owned(),
                    close_existing: false,
                },
            )
            .unwrap(),
            Request::with_params(
                Method::ElectionReset,
                &ElectionResetParams {
                    election: "proxy".to_owned(),
                    close_existing: false,
                },
            )
            .unwrap(),
            Request::with_params(
                Method::FlowsClose,
                &FlowsCloseParams {
                    all: true,
                    ..Default::default()
                },
            )
            .unwrap(),
            Request::new(Method::DaemonReload),
        ] {
            let resp = crate::ipc::client::send_unary(&status_sock, &write_req)
                .await
                .unwrap();
            assert!(!resp.ok, "status.sock must refuse {}", write_req.method);
            assert_eq!(
                resp.error.as_ref().unwrap().code,
                ErrorCode::PermissionDenied
            );
        }

        // 3. Full candidate health & live snapshot work on BOTH status.sock and admin.sock.
        let snap: StatusSnapshot =
            crate::ipc::client::call_on(&admin_sock, &Request::new(Method::StatusSnapshot))
                .await
                .unwrap();
        assert_eq!(snap.schema, 1);
        assert_eq!(snap.flows.to_upstream, 0);

        let nodes: NodesListResult =
            crate::ipc::client::call_on(&status_sock, &Request::new(Method::NodesList))
                .await
                .unwrap();
        assert_eq!(nodes.nodes.len(), 2);
        assert!(
            nodes
                .nodes
                .iter()
                .all(|n| n.health.as_ref().is_some_and(|h| h.alive && h.probed)),
            "both probed candidates must carry live health: {:?}",
            nodes.nodes
        );

        let elections: ElectionsListResult =
            crate::ipc::client::call_on(&admin_sock, &Request::new(Method::ElectionsList))
                .await
                .unwrap();
        assert_eq!(elections.elections[0].candidate_list.len(), 2);

        // 4. Rules, assets, and live route explanation.
        let rules: RulesListResult =
            crate::ipc::client::call_on(&status_sock, &Request::new(Method::RulesList))
                .await
                .unwrap();
        assert_eq!(rules.rules.len(), 1);
        assert_eq!(rules.rules[0].name.as_deref(), Some("example-rule"));

        let explain: RouteExplainResult = crate::ipc::client::call_on(
            &status_sock,
            &Request::with_params(
                Method::RouteExplain,
                &RouteExplainParams {
                    destination: "example.com:443".to_owned(),
                    source: None,
                    domain: None,
                    protocol: Some(FlowL4::Tcp),
                    include_trace: true,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(explain.rule_name.as_deref(), Some("example-rule"));
        assert!(explain.trace.is_some());

        // 5. Pin, verify override, close active flow cleanly without panic inflation, reset.
        let flow_id = daer_observe::FlowId::new(77);
        let (local, _remote) = tokio::io::duplex(64);
        let tracked = daer_control::TrackedUpstream::tracked(
            Box::new(local),
            &ctx.flows,
            daer_control::FlowRegistration {
                flow_id,
                l4: daer_control::FlowL4::Tcp,
                generation: daer_control::GenerationId::new(1),
                source: "127.0.0.1:41000".parse().unwrap(),
                destination: "93.184.216.34:443".parse().unwrap(),
                domain: Some("example.com".to_owned()),
                domain_source: Some(daer_control::DomainSource::Sniff),
                process: Some("curl".to_owned()),
                rule: "example-rule".to_owned(),
                outbound: "proxy".to_owned(),
                node: Some("n1".to_owned()),
            },
        );
        ctx.supervisor.spawn_tracked(flow_id, async move {
            let _keep = tracked;
            std::future::pending().await
        });
        tokio::task::yield_now().await;

        let listed: FlowsListResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(Method::FlowsList, &FlowsListParams::default()).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(listed.total, 1);
        assert_eq!(listed.flows[0].node.as_deref(), Some("n1"));

        let pinned: ElectionSetResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(
                Method::ElectionSet,
                &ElectionSetParams {
                    election: "proxy".to_owned(),
                    node: "n2".to_owned(),
                    close_existing: true,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(pinned.pinned);
        assert_eq!(pinned.closed_flows, 1);
        tokio::time::timeout(Duration::from_secs(2), ctx.supervisor.drain())
            .await
            .unwrap();
        assert_eq!(ctx.supervisor.metrics().snapshot().panicked, 0);
        assert!(ctx.flows.is_empty());

        // Empty flows.close filter must be rejected cleanly; valid filter succeeds.
        let empty_close = crate::ipc::client::send_unary(
            &admin_sock,
            &Request::with_params(Method::FlowsClose, &FlowsCloseParams::default()).unwrap(),
        )
        .await
        .unwrap();
        assert!(!empty_close.ok);
        assert_eq!(empty_close.error.unwrap().code, ErrorCode::InvalidRequest);

        let closed_none: FlowsCloseResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(
                Method::FlowsClose,
                &FlowsCloseParams {
                    all: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(closed_none.closed, 0);

        let reset_res: ElectionResetResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(
                Method::ElectionReset,
                &ElectionResetParams {
                    election: "proxy".to_owned(),
                    close_existing: false,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(reset_res.reset);
        assert!(overrides.get("proxy").is_none());

        // 6. On-demand config-scoped probe (no arbitrary URLs accepted).
        let probe_res: ElectionProbeResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(
                Method::ElectionProbe,
                &ElectionProbeParams {
                    election: "proxy".to_owned(),
                    node: Some("n1".to_owned()),
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(probe_res.election, "proxy");
        assert_eq!(probe_res.probed, 1);

        // 7. Synchronous daemon.reload round-trip via reload channel.
        let reload_responder = tokio::spawn(async move {
            let cmd = reload_rx.recv().await.expect("receives reload command");
            assert_eq!(cmd.scope, ReloadScope::All);
            let _ = cmd.reply.send(Ok(DaemonReloadResult {
                scope: cmd.scope,
                reloaded: true,
                previous: "gen1".to_owned(),
                generation: "gen2".to_owned(),
                routing_changed: true,
                build_time_ms: 5,
                rules: 1,
                groups: 1,
                elections: 1,
                nodes: 2,
                warnings: Vec::new(),
            }));
        });
        let reloaded: DaemonReloadResult = crate::ipc::client::call_on(
            &admin_sock,
            &Request::with_params(
                Method::DaemonReload,
                &DaemonReloadParams {
                    scope: ReloadScope::All,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(reloaded.reloaded);
        assert_eq!(reloaded.generation, "gen2");
        reload_responder.await.unwrap();

        // 8. Live streaming: subscribe.metrics & subscribe.events push NDJSON frames cleanly.
        let mut metrics_sub = crate::ipc::client::StreamSubscription::connect(
            &status_sock,
            &Request::with_params(
                Method::SubscribeMetrics,
                &SubscribeMetricsParams {
                    interval_ms: Some(250),
                },
            )
            .unwrap()
            .with_id("m1"),
        )
        .await
        .unwrap();
        assert!(metrics_sub.ack().ok);
        assert_eq!(metrics_sub.ack().generation.as_deref(), Some("gen1"));
        let frame = tokio::time::timeout(Duration::from_secs(2), metrics_sub.next_frame())
            .await
            .unwrap()
            .unwrap()
            .expect("receives metrics frame");
        assert_eq!(frame.event, StreamEventKind::Metrics);
        let sample: MetricsSample = serde_json::from_value(frame.data.unwrap()).unwrap();
        assert_eq!(sample.generation, "gen1");

        let mut events_sub = crate::ipc::client::StreamSubscription::connect(
            &admin_sock,
            &Request::with_params(
                Method::SubscribeEvents,
                &SubscribeEventsParams {
                    min_level: Some("warn".to_owned()),
                    codes: vec!["flow.".to_owned()],
                    flow_id: None,
                },
            )
            .unwrap()
            .with_id("e1"),
        )
        .await
        .unwrap();
        assert!(events_sub.ack().ok);
        ctx.events.publish(crate::ipc::events::LiveEvent {
            ts_ms: 1,
            level: "info".to_owned(),
            target: "test".to_owned(),
            code: Some("flow.accepted".to_owned()),
            flow_id: Some("f01".to_owned()),
            message: "filtered out by level".to_owned(),
            fields: serde_json::Map::new(),
        });
        ctx.events.publish(crate::ipc::events::LiveEvent {
            ts_ms: 2,
            level: "warn".to_owned(),
            target: "test".to_owned(),
            code: Some("flow.dial_failed".to_owned()),
            flow_id: Some("f02".to_owned()),
            message: "dial failed".to_owned(),
            fields: serde_json::Map::new(),
        });
        let ev_frame = tokio::time::timeout(Duration::from_secs(2), events_sub.next_frame())
            .await
            .unwrap()
            .unwrap()
            .expect("receives filtered event");
        assert_eq!(ev_frame.event, StreamEventKind::Log);
        assert_eq!(ev_frame.data.unwrap()["code"], "flow.dial_failed");

        // 9. Clean shutdown closes streams and removes both sockets.
        let _ = shutdown_tx.send(true);
        let _ = status_task.await;
        let _ = admin_task.await;
        assert!(!status_sock.exists());
        assert!(!admin_sock.exists());
    }

    #[test]
    fn candidate_selector_resolves_index_suffix_and_rejects_ambiguity() {
        let candidates = vec![
            "@superman:us-vip-01".to_owned(),
            "@superman:us-vip-02".to_owned(),
            "@superman:japan-vip-01".to_owned(),
            "@superman:singapore-vip".to_owned(),
        ];
        assert_eq!(
            resolve_candidate_selector("@superman:us-vip-01", &candidates).unwrap(),
            "@superman:us-vip-01"
        );
        assert_eq!(
            resolve_candidate_selector("3", &candidates).unwrap(),
            "@superman:japan-vip-01"
        );
        assert_eq!(
            resolve_candidate_selector("japan-vip-01", &candidates).unwrap(),
            "@superman:japan-vip-01"
        );
        assert_eq!(
            resolve_candidate_selector("singapore", &candidates).unwrap(),
            "@superman:singapore-vip"
        );
        assert!(resolve_candidate_selector("us-vip", &candidates).is_err());
        assert!(resolve_candidate_selector("nonexistent", &candidates).is_err());
    }
}
