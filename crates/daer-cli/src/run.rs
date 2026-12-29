// SPDX-License-Identifier: AGPL-3.0-only

//! The `run` subcommand: the daemon entry point.
//!
//! # What it does, in order
//!
//! 1. loads and validates the configuration (a bad file must fail before any kernel state
//!    is touched);
//! 2. creates the private ingress namespace, moves the peer into it, and binds the
//!    transparent port inside it (`IP_TRANSPARENT`; `CAP_SYS_ADMIN` + `CAP_NET_ADMIN`);
//! 3. attaches the datapath, including the peer hook inside the namespace;
//! 4. serves until `SIGINT`/`SIGTERM` or a reload.
//!
//! # Why `--no-datapath`
//!
//! Attaching needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` (the verifier's
//! `allow_ptr_leaks` gate for variable-offset packet parsing) and `CAP_SYS_ADMIN` (the
//! private ingress namespace). Without them the accept/relay path is
//! still exercisable — a flow that reaches the transparent port is routed and relayed
//! exactly as it would be — but **nothing is redirected into it**, so it is a
//! development and container probe, not a proxy. The listener itself still binds with
//! `IP_TRANSPARENT`, so `--no-datapath` removes the `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN`
//! requirements, not `CAP_NET_ADMIN`. Starting without saying so would be the
//! worst outcome: a running daemon that silently forwards nothing.
//!
//! # Reload
//!
//! `SIGHUP` re-reads the configuration and publishes a new generation. A generation that
//! fails to build publishes nothing, so a typo cannot stop a working proxy.

use crate::preflight;
use crate::sd_notify::Notifier;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use daer_config::WanInterface;
use daer_control::daemon::{BoundListeners, Daemon, resolve_interfaces};
use daer_control::datapath;
use daer_control::datapath::{DEVICE, PEER};
use daer_control::decide::{CompiledRouting, RouterOptions};
use daer_control::rule_provider::{
    DEFAULT_TIMEOUT as DEFAULT_REFRESH_TIMEOUT, ProviderSchedule, RefreshOutcome,
    refresh_rule_provider,
};
use daer_control::subscription::DEFAULT_TIMEOUT as DEFAULT_LOAD_TIMEOUT;
use daer_outbound::SocketConfig;
use daer_routing::RuleProviderPool;

/// How the daemon was asked to run.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Configuration path.
    pub config: PathBuf,
    /// Path to the compiled datapath object.
    pub object: PathBuf,
    /// Serve without attaching the kernel program.
    pub no_datapath: bool,
    /// Enable active denial feedback at the private ingress.
    pub udp_reject: bool,
    /// Report what would happen and change nothing.
    ///
    /// A dry run builds the generation, validates the object and reads the capabilities, then
    /// exits — before the port is bound, before the device pair or ingress namespace is
    /// created, before any sysctl or policy route is written, and before `bpf()`. It needs no
    /// capability (ADR-0029).
    pub dry_run: bool,
    /// How long a stop may wait for live flows before the process exits.
    ///
    /// The listener stops accepting immediately. This is the upper bound for traffic that was
    /// already relayed, and the value the service unit shortens to keep restarts responsive.
    pub shutdown_timeout: Duration,
}

/// Runs the daemon until a signal stops it.
///
/// # Errors
///
/// Returns a message instead of a panic for every expected failure: a missing object, a
/// port that cannot be bound, a configuration that does not compile, or a datapath that
/// cannot be attached.
pub async fn run(options: RunOptions) -> anyhow::Result<()> {
    // TCX is the only TC attachment mode (ADR-0042). Fail before loading a configuration or
    // creating a namespace when the kernel cannot provide an fd-owned link.
    if !options.no_datapath {
        daer_ebpf::require_tcx()?;
    }
    let run_started = Instant::now();
    // The unit is `Type=notify`: every status below is visible as the unit's state, and the
    // final `READY=1` is what tells systemd the proxy can actually serve. Outside systemd
    // this is a no-op, so a foreground `daer run` behaves exactly as before.
    let notifier = Notifier::from_env();
    notifier.status("loading configuration");
    // ADR-0006: one loader for the data path and the diagnostics. Startup and `SIGHUP` both go
    // through it, so a subscription node cannot exist in `daer route nodes` and not in the
    // running daemon.
    let resolved = daer_control::load_resolved(&options.config).await?;
    crate::incident::set_config_path(&options.config);
    // The same resolved pool serves the dry run and the daemon. Cloning the handle before the
    // configuration is moved keeps the dry run from silently compiling a different program:
    // without it, a file-backed `rule-set(...)` is "unknown" in `--dry-run` while the daemon
    // resolves it normally (ADR-0006 / [INV-LOADER-01]).
    let rule_providers = resolved.rule_providers.pool.clone();
    let initial_assets = build_assets_status(
        &resolved.config,
        &resolved.subscriptions,
        &resolved.rule_providers.providers,
    );
    let loaded = resolved.config;
    // The bootstrap subscriber was installed before `load_resolved`, so subscription and
    // provider warnings are visible. This applies the configuration's level; a malformed
    // directive is a startup error, not a silent fallback to `info`.
    super::set_log_filter(&loaded.log_level)
        .map_err(|msg| anyhow::Error::new(daer_config::ConfigError::new("log-level", msg)))?;
    for warning in &resolved.warnings {
        daer_observe::warn!(daer_observe::EventCode::DaemonConfigWarning,%warning, "configuration warning");
    }

    // The host forwarding policy is the operator's, not daer's. A dry run reports a missing
    // prerequisite without failing; a real run checks again in `PreparedIngress::prepare`
    // and refuses before it creates a device or changes a route.
    if options.dry_run
        && !options.no_datapath
        && let Err(error) = datapath::check_host_sysctls()
    {
        daer_observe::warn!(
            daer_observe::EventCode::DryRunHostSysctlMissing,
            %error,
            "host sysctl prerequisite is not met; a real run would refuse to start"
        );
    }

    notifier.status("waiting for network interfaces");
    // Interfaces first: `auto` is resolved once, so a reload cannot silently move the
    // attachment to a different interface.
    //
    // `disable-waiting-network` decides what "no default route" means: with it off (the default)
    // daer waits, because a daemon started by systemd before DHCP has finished would otherwise
    // exit and stay down; with it on, a missing route is fatal immediately, which is what a
    // container with a static route wants.
    let (lan, wan) = wait_for_interfaces(
        &loaded.lan_interface,
        &loaded.wan_interface,
        !loaded.disable_waiting_network,
    )
    .await?;
    daer_observe::info!(
        daer_observe::EventCode::DaemonInterfacesResolved,
        ?lan,
        ?wan,
        "interfaces resolved"
    );

    // ADR-0029: the dry run ends here. Everything above this line reads the box; everything
    // below it mutates the box (namespace, bind, veth pair, sysctls, policy route) or the
    // kernel (BPF load, tc attach). Returning before the first mutation is what makes
    // "--dry-run" mean "changed nothing" rather than "did everything, then exited".
    if options.dry_run {
        return report_plan(&loaded, &rule_providers, &options, &lan, &wan).await;
    }

    // Compile and validate the routing rules before mutating any kernel state (namespace,
    // sockets, or BPF). This also computes the kernel policy needed by `attach` so `gen1`
    // can be built once — already carrying the live `KernelObserver` — without a second
    // startup generation rebuild (ADR-0066).
    let compiled = CompiledRouting::compile(&loaded, Some(&rule_providers))
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    // Install signal handlers before preparing the namespace or attaching eBPF so an early
    // SIGTERM or SIGHUP arriving during startup is never dropped.
    #[cfg(unix)]
    let signals = Signals::install()?;

    notifier.status("preparing the private ingress");

    // The socket mark, decided once for the whole run.
    //
    // Every socket consumer has to agree or the proxy captures its own traffic and loops:
    // the generation's dialers, the transparent listeners (including their replies), the
    // DNS upstreams, reload-time subscription and rule-set fetches, and the
    // datapath's `PARAM.socket_mark`. `--no-datapath` deliberately gets `None`: nothing
    // is redirected, so there is no capture loop to evade; the listener still needs
    // `CAP_NET_ADMIN` for `IP_TRANSPARENT`.
    let so_mark = if options.no_datapath {
        None
    } else {
        Some(DEFAULT_SOCKET_MARK)
    };
    let socket_config = match so_mark {
        Some(mark) => SocketConfig::default().with_mark(mark),
        None => SocketConfig::default(),
    };

    // The DNS half is built first, and its Fake-IP pool and snooper are handed to every
    // generation. Without this the pool existed and nothing wrote to it: the resolver's
    // synthetic addresses were unknown to the router, so Fake-IP could never work through
    // the daemon. One pool for the process also survives a reload, which is what a client's
    // open connections to a synthetic address require.
    let (mut dns, fake_ip, snooper, dns_resolver) =
        start_dns(&loaded, &options, socket_config.clone()).await?;
    // Runtime election overrides are process state, not configuration. Load them before
    // the first generation so a pinned election is serving from the first packet, and
    // share the same handle across reloads so a pin does not disappear on SIGHUP.
    let overrides = Arc::new(daer_control::ElectionOverrides::load(None));
    let base_options = RouterOptions::for_config(&options.config)
        .with_socket_mark(so_mark)
        .with_fake_ip(fake_ip)
        .with_dns_snooper(Some(snooper))
        .with_dns_resolver(dns_resolver)
        .with_overrides(Arc::clone(&overrides))
        // A dial's span reaches the journal. Without this the transport's recorder is filled
        // by netune and dropped, so "why is this node slow" has no answer in any log — which is
        // exactly the state the daemon was in before the observer existed.
        .with_dial_observer(Some(std::sync::Arc::new(daer_outbound::LogObserver)))
        .with_rule_providers(Some(rule_providers));
    // The ingress namespace is created before the listeners: a socket belongs to the
    // network namespace that was current when it was created, and `bpf_sk_assign` can only
    // hand a redirected packet to a listener in the packet's namespace. `--no-datapath`
    // has no redirect and therefore no namespace.
    let ingress = if options.no_datapath {
        None
    } else {
        Some(
            daer_control::PreparedIngress::prepare()
                .map_err(|error| anyhow::anyhow!("cannot prepare the private ingress: {error}"))?,
        )
    };
    let bound =
        BoundListeners::bind(ingress, so_mark).map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut telemetry = None;
    let (ebpf, datapath_status, options_router): (
        Option<daer_control::datapath::Attached>,
        daer_control::daemon::DatapathStatus,
        RouterOptions,
    ) = if options.no_datapath {
        daer_observe::warn!(
            daer_observe::EventCode::DaemonNoDatapath,
            "serving without the kernel datapath (--no-datapath): nothing is redirected \
             into the transparent port, so no traffic is actually proxied"
        );
        (
            None,
            daer_control::daemon::DatapathStatus {
                attached: false,
                skipped: vec!["--no-datapath".to_owned()],
            },
            base_options,
        )
    } else {
        notifier.status("attaching the kernel datapath");
        let kernel_policy = compiled.kernel_policy();
        let mut attached = attach(&bound, &options, &lan, &wan, so_mark, &kernel_policy).await?;
        let with_observer = base_options.with_kernel_observer(Some(attached.observer()));
        telemetry = Some(attached.take_telemetry().map_err(anyhow::Error::msg)?);
        (
            Some(attached),
            daer_control::daemon::DatapathStatus {
                attached: true,
                skipped: Vec::new(),
            },
            with_observer,
        )
    };

    // Build `gen1` once, already wired with the datapath's `KernelObserver` (mac/dscp/pname).
    let mut daemon = Daemon::from_bound_compiled(bound, &loaded, compiled, &options_router)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    daemon.datapath = datapath_status;
    if options.udp_reject
        && let Some(attached) = ebpf.as_ref()
    {
        attached.enable_udp_feedback(&daemon, so_mark.context("missing feedback socket mark")?)?;
    }
    daemon.generation().router().reconcile_overrides();
    for warning in daemon.generation().warnings() {
        daer_observe::warn!(daer_observe::EventCode::DaemonConfigWarning,%warning, "configuration warning");
    }
    daer_observe::info!(daer_observe::EventCode::DaemonListening,
        port = daemon.port,
        so_mark = ?so_mark,
        namespace = daemon
            .ingress()
            .map(|ingress| ingress.namespace.name()),
        generation = %daemon.generation().describe(),
        "listening for redirected flows"
    );

    // ADR-0006: health scheduling is part of the daemon, not an optional extra. Without it a
    // latency policy's alive set stays empty and every flow to such a group is refused.
    let mut health = start_health(&daemon);

    // The datapath's counters and ring were dead before ADR-0040. The reader starts with the
    // service and is aborted with it; a dropped event is counted by the kernel and therefore
    // visible in the next `DatapathEvent`/`DatapathStats` pair.
    let bpf_snapshot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let telemetry_task = telemetry
        .map(|telemetry| spawn_datapath_telemetry(telemetry, std::sync::Arc::clone(&bpf_snapshot)));

    let assets = Arc::new(std::sync::RwLock::new(initial_assets));
    let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
    let (ipc_shutdown_tx, ipc_shutdown_rx) = tokio::sync::watch::channel(false);
    let ipc_ctx = Arc::new(crate::ipc::server::IpcContext::new(
        daemon.generations(),
        Arc::clone(&daemon.ids),
        daemon.supervisor.handle(),
        daemon.flow_registry(),
        daemon.datagram_stats(),
        dns.as_ref().map(|server| Arc::clone(&server.resolver)),
        Arc::clone(&bpf_snapshot),
        daemon.datapath.clone(),
        daemon.port,
        daemon
            .ingress()
            .map(|ingress| ingress.namespace.name().to_owned()),
        daemon
            .datagrams
            .as_ref()
            .is_some_and(|ingress| ingress.feedback_enabled()),
        Some(options.config.clone()),
        run_started,
        Arc::clone(&assets),
        crate::ipc::events::global_bus(),
        Some(reload_tx),
        ipc_shutdown_rx,
    ));

    // Publish this run's crash-fallback state file before accepting IPC requests or
    // signalling readiness.
    write_state_file(&ipc_ctx);

    let (status_task, admin_task) = spawn_ipc_endpoints(Arc::clone(&ipc_ctx));

    let result = serve_until_signal(ServeInputs {
        #[cfg(unix)]
        signals,
        daemon: &daemon,
        config: &loaded,
        options: &options,
        router_options: &options_router,
        ebpf: ebpf.as_ref(),
        health: &mut health,
        resolved_pool: &resolved.rule_providers.pool,
        notifier: &notifier,
        dns: dns.as_mut(),
        ipc: Arc::clone(&ipc_ctx),
        reload_rx,
        socket_config: socket_config.clone(),
    })
    .await;
    let _ = ipc_shutdown_tx.send(true);
    for task in [status_task, admin_task].into_iter().flatten() {
        let _ = task.await;
    }
    if let Some(task) = telemetry_task {
        task.abort();
        let _ = task.await;
    }
    health.stop();
    if let Some(dns) = dns {
        dns.stop().await;
    }
    // Dropping `Attached` closes every fd-owned TCX and cgroup `bpf_link` directly in the
    // kernel. Normal field drop order does the rest: `Daemon` closes the listeners, then
    // `IngressNamespace` removes `daer0` via netlink and detaches `/run/netns/daer0ns`,
    // letting the kernel reclaim all namespace-scoped routes, rules, and sysctls atomically.
    result
}

/// Binds `/run/daer/status.sock` (read-only) and `/run/daer/admin.sock` (read+write),
/// applies opt-in group delegation (`DAER_STATUS_GROUP`, `DAER_ADMIN_GROUP`), and spawns
/// both unified NDJSON v1 IPC listeners (ADR-0068).
fn spawn_ipc_endpoints(
    ctx: Arc<crate::ipc::server::IpcContext>,
) -> (
    Option<tokio::task::JoinHandle<()>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let status_path = crate::ipc::status_socket_path();
    let admin_path = crate::ipc::admin_socket_path();

    let bound_status = match crate::local_rpc::bind_private(&status_path) {
        Ok(bound) => Some(bound),
        Err(error) => {
            daer_observe::debug!(
                daer_observe::EventCode::DaemonStatusSocketFailed,
                path = %status_path.display(),
                %error,
                "could not bind the read-only status socket"
            );
            None
        }
    };
    let bound_admin = match crate::local_rpc::bind_private(&admin_path) {
        Ok(bound) => Some(bound),
        Err(error) => {
            daer_observe::warn!(
                daer_observe::EventCode::ElectionSocketFailed,
                path = %admin_path.display(),
                %error,
                "could not bind the runtime admin socket"
            );
            None
        }
    };

    let status_gid = crate::ipc::group_gid_from_env(crate::ipc::STATUS_GROUP_ENV);
    let admin_gid = crate::ipc::group_gid_from_env(crate::ipc::ADMIN_GROUP_ENV);
    let runtime_dir = if status_path == Path::new(daer_ipc::STATUS_SOCKET_PATH)
        || admin_path == Path::new(daer_ipc::ADMIN_SOCKET_PATH)
    {
        Path::new(daer_ipc::ADMIN_SOCKET_PATH).parent()
    } else {
        None
    };
    let status_delegation = bound_status
        .as_ref()
        .map(|_| (status_path.as_path(), status_gid));
    let admin_delegation = bound_admin
        .as_ref()
        .map(|_| (admin_path.as_path(), admin_gid));
    if let Err(error) =
        crate::ipc::apply_delegation(runtime_dir, status_delegation, admin_delegation)
    {
        daer_observe::warn!(
            daer_observe::EventCode::ElectionSocketFailed,
            path = %admin_path.display(),
            %error,
            "could not delegate local IPC socket access; sockets remain owner-only"
        );
    }

    let status_task = bound_status.and_then(|bound| {
        crate::ipc::server::spawn_endpoint(
            bound,
            "status",
            daer_ipc::SocketScope::Read,
            Arc::clone(&ctx),
        )
    });
    let admin_task = bound_admin.and_then(|bound| {
        crate::ipc::server::spawn_endpoint(bound, "admin", daer_ipc::SocketScope::Admin, ctx)
    });
    (status_task, admin_task)
}

/// Builds credential-free asset status metadata for `assets.status` (ADR-0068).
fn build_assets_status(
    config: &daer_config::Config,
    subscriptions: &[daer_control::ResolvedSubscription],
    providers: &[daer_control::ResolvedRuleProvider],
) -> daer_ipc::AssetsStatusResult {
    let now = crate::ipc::now_ms();
    let subs = subscriptions
        .iter()
        .map(|sub| daer_ipc::SubscriptionStatusView {
            name: sub.name.clone(),
            source: if sub.fallback.is_some() {
                "cache".to_owned()
            } else {
                "network".to_owned()
            },
            accepted: sub.accepted,
            unsupported: 0,
            rejected: sub.rejected,
            refreshed_at_ms: sub.fetched_at.saturating_mul(1_000),
            last_error: sub.fallback.as_ref().map(ToString::to_string),
        })
        .collect();
    let rule_providers = providers
        .iter()
        .map(|provider| {
            let interval_secs = config
                .rule_provider
                .iter()
                .find(|decl| decl.name == provider.name)
                .and_then(|decl| decl.interval.as_ref())
                .and_then(|span| span.as_std())
                .map(|dur| dur.as_secs());
            daer_ipc::RuleProviderStatusView {
                name: provider.name.clone(),
                kind: match provider.provider_type {
                    daer_config::ProviderType::File => "file".to_owned(),
                    daer_config::ProviderType::Http => "http".to_owned(),
                },
                format: match provider.format {
                    daer_config::ProviderFormat::Drb => "drb".to_owned(),
                    daer_config::ProviderFormat::Text => "text".to_owned(),
                },
                interval_secs,
                domain_count: provider.domains,
                ip_count: provider.intervals,
                source: if provider.error.is_some() {
                    "failed".to_owned()
                } else if provider.from_cache {
                    "cache".to_owned()
                } else {
                    match provider.provider_type {
                        daer_config::ProviderType::File => "file".to_owned(),
                        daer_config::ProviderType::Http => "network".to_owned(),
                    }
                },
                refreshed_at_ms: Some(now),
                last_error: provider.error.clone(),
            }
        })
        .collect();
    daer_ipc::AssetsStatusResult {
        subscriptions: subs,
        rule_providers,
    }
}

/// Writes the versioned status snapshot atomically to `/run/daer/state.json`.
///
/// The live IPC sockets assemble snapshots directly from in-memory atomics; this file is
/// strictly the crash fallback when the daemon is no longer running.
fn write_state_file(ctx: &crate::ipc::server::IpcContext) {
    let snapshot = ctx.build_snapshot();
    let state_path = crate::status::state_path();
    let Ok(mut bytes) = serde_json::to_vec_pretty(&snapshot) else {
        return;
    };
    bytes.push(b'\n');
    if let Err(error) = crate::private_fs::write_atomic(&state_path, &bytes) {
        daer_observe::debug!(
            daer_observe::EventCode::DaemonStateWriteFailed,
            path = %state_path.display(),
            %error,
            "could not write the runtime state snapshot"
        );
    }
}

/// How often the datapath ring is drained and how often counters are snapshotted.
const DATAPATH_TELEMETRY_TICK: Duration = Duration::from_secs(1);
const DATAPATH_COUNTER_TICKS: u64 = 10;
const DATAPATH_EVENTS_PER_TICK: usize = 256;

/// Drains the kernel's structured events and publishes counter deltas.
///
/// The ring is rate-limited per key by the datapath; it is the explanation, not the
/// measurement. The counter delta is the measurement, emitted only when it is non-zero so an
/// idle daemon does not write a line every ten seconds.
fn spawn_datapath_telemetry(
    mut telemetry: daer_ebpf::telemetry::DatapathTelemetry,
    snapshot: std::sync::Arc<std::sync::Mutex<Option<daer_ebpf::telemetry::BpfCounters>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DATAPATH_TELEMETRY_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut previous = telemetry.read_counters().ok();
        if let Some(current) = previous.as_ref() {
            *snapshot.lock().unwrap_or_else(|e| e.into_inner()) = Some(current.clone());
        }
        let mut ticks = 0u64;
        loop {
            ticker.tick().await;
            for event in telemetry.drain_events(DATAPATH_EVENTS_PER_TICK) {
                let pname = String::from_utf8_lossy(&event.pname)
                    .trim_end_matches('\0')
                    .to_owned();
                daer_observe::warn!(
                    daer_observe::EventCode::DatapathEvent,
                    event_type = %daer_ebpf::telemetry::event_type_name(event.kind),
                    pid = event.pid,
                    pname = %pname,
                    outbound = event.outbound,
                    l4proto = event.l4proto,
                    sip = %daer_ebpf::telemetry::event_address(event.sip),
                    dip = %daer_ebpf::telemetry::event_address(event.dip),
                    sport = event.sport,
                    dport = event.dport,
                    monotonic_ns = event.timestamp,
                    "datapath event"
                );
            }
            ticks = ticks.wrapping_add(1);
            if !ticks.is_multiple_of(DATAPATH_COUNTER_TICKS) {
                continue;
            }
            match telemetry.read_counters() {
                Ok(now) => {
                    if let Some(before) = previous.as_ref() {
                        let delta = now.delta(before);
                        if !delta.is_zero() {
                            daer_observe::info!(
                                daer_observe::EventCode::DatapathStats,
                                interval_ms = DATAPATH_TELEMETRY_TICK.as_millis()
                                    * u128::from(DATAPATH_COUNTER_TICKS),
                                counters = ?delta.nonzero().collect::<Vec<_>>(),
                                "datapath counters"
                            );
                        }
                    }
                    *snapshot.lock().unwrap_or_else(|e| e.into_inner()) = Some(now.clone());
                    previous = Some(now);
                }
                Err(error) => {
                    daer_observe::warn!(
                        daer_observe::EventCode::DatapathTelemetryFailed,
                        %error,
                        "datapath telemetry read failed"
                    );
                }
            }
        }
    })
}

/// Prepares the DNS half and starts a server **only when the configuration asks for one**.
///
/// # Why the daemon has a DNS half at all
///
/// A transparent proxy that does not answer DNS cannot route by name for a client that
/// resolves through it, and — more concretely — Fake-IP has nowhere to allocate an address.
/// The resolver already existed as its own subcommand, but `daer run` never started it, so
/// the daemon's `FakeIpPool` and `DnsSnooper` were empty structs nothing wrote to: every
/// synthetic destination was unknown, and `domain(...)` rules could only fire from a
/// sniffed SNI.
///
/// # Why the server is conditional
///
/// Binding `0.0.0.0:53` unconditionally is not a convenience, it is a regression: a box
/// already running `systemd-resolved` (or any resolver on port 53) would see `daer run` fail
/// with `EADDRINUSE`, and a box that does not want daer to be its resolver would have one
/// installed anyway. The listener is started when the operator said so — `dns.bind` is set,
/// or Fake-IP is enabled, which has no meaning without a resolver to hand out the synthetic
/// addresses. Otherwise the daemon still builds the pool and the snooper (so a later reload
/// that turns Fake-IP on needs no second path) and says at `INFO` that it is not serving.
///
/// # Why the state is returned rather than owned here
///
/// The pool and the snooper are the *contract* between the two halves: DNS writes a
/// name-to-address mapping, the data path reads it back. They are owned by the process (this
/// function hands them to `RouterOptions`, which every generation clones) so a `SIGHUP`
/// reload keeps the mappings a client's open connections depend on.
///
/// # Errors
///
/// Returns the resolver build error or, when the server was asked for, the bind error. Both
/// are load-time failures: a daemon that cannot answer the queries it was configured to serve
/// is a configuration the operator has to fix, not one to serve around.
async fn start_dns(
    config: &daer_config::Config,
    options: &RunOptions,
    socket_config: SocketConfig,
) -> anyhow::Result<(
    Option<DnsHandle>,
    Option<std::sync::Arc<daer_dns::FakeIpPool>>,
    std::sync::Arc<daer_dns::DnsSnooper>,
    Option<std::sync::Arc<daer_dns::Resolver>>,
)> {
    // The pool is built from the configuration even when Fake-IP is disabled: the type
    // reports `is_enabled()`, and building it unconditionally means a reload that turns
    // Fake-IP on does not need a second constructor path.
    let fake_ip = std::sync::Arc::new(
        daer_dns::FakeIpPool::from_config(&config.dns.fake_ip)
            .map_err(|error| anyhow::anyhow!("dns.fake-ip: {error}"))?,
    );
    let snooper = std::sync::Arc::new(daer_dns::DnsSnooper::default());

    // The listener is the operator's explicit decision. Fake-IP is a mode of that listener,
    // not a second way to start one: validation rejects Fake-IP without `dns.bind`, so the
    // daemon never binds port 53 as a side effect of enabling an answer mode.
    let intercept_dns = config.dns.effective_intercept();
    let wants_server = config.dns.bind.is_some();
    let transports = crate::dns::transports(config, socket_config)?;
    let resolver = std::sync::Arc::new(
        daer_dns::Resolver::with_state(
            config,
            transports,
            std::sync::Arc::clone(&fake_ip),
            std::sync::Arc::clone(&snooper),
        )
        .map_err(|error| anyhow::anyhow!("cannot build the dns resolver: {error}"))?,
    );
    let intercepted_resolver = intercept_dns.then(|| std::sync::Arc::clone(&resolver));

    if !wants_server {
        if intercept_dns {
            daer_observe::info!(
                daer_observe::EventCode::DaemonDnsStarted,
                plan = "intercept",
                fake_ip = fake_ip.is_enabled(),
                "transparent dns interception active: :53 flows are answered in-process \
                 without `dns.bind` or /etc/resolv.conf changes"
            );
        } else {
            daer_observe::info!(
                daer_observe::EventCode::DaemonDnsNotStarted,
                "dns service inactive: neither `dns.intercept` nor `dns.bind` is enabled"
            );
        }
        return Ok((None, Some(fake_ip), snooper, intercepted_resolver));
    }

    let plan = crate::dns::Plan::resolve(config).map_err(anyhow::Error::msg)?;
    let (shutdown, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut udp_shutdown = shutdown.subscribe();
    let mut tcp_shutdown = shutdown.subscribe();
    let address = plan.address;
    let (socket, listener) = daer_dns::bind_listeners(address)
        .await
        .context("bind DNS listeners")?;
    let mut tasks = tokio::task::JoinSet::new();
    {
        let resolver = std::sync::Arc::clone(&resolver);
        tasks.spawn(async move {
            daer_dns::serve_udp_on(socket, resolver, async move {
                let _ = udp_shutdown.recv().await;
            })
            .await
        });
    }
    {
        let resolver = std::sync::Arc::clone(&resolver);
        tasks.spawn(async move {
            daer_dns::serve_tcp_on(listener, resolver, async move {
                let _ = tcp_shutdown.recv().await;
            })
            .await
        });
    }
    daer_observe::info!(daer_observe::EventCode::DaemonDnsStarted,
        plan = %plan.describe(),
        fake_ip = fake_ip.is_enabled(),
        "dns server started: name-based routing and fake-ip are live"
    );
    let _ = options;
    Ok((
        Some(DnsHandle {
            shutdown,
            tasks,
            resolver,
        }),
        Some(fake_ip),
        snooper,
        intercepted_resolver,
    ))
}

/// The running DNS server, stopped on shutdown.
///
/// The set cancels both listeners on any early return from startup.
struct DnsHandle {
    shutdown: tokio::sync::broadcast::Sender<()>,
    tasks: tokio::task::JoinSet<Result<(), daer_dns::ServerError>>,
    /// The resolver behind both servers, for the live snapshot.
    resolver: std::sync::Arc<daer_dns::Resolver>,
}

impl DnsHandle {
    /// Signals both servers and waits for them.
    async fn stop(mut self) {
        let _ = self.shutdown.send(());
        while let Some(result) = self.tasks.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    daer_observe::warn!(daer_observe::EventCode::DaemonDnsStoppedWithError,%error, "dns server stopped with an error")
                }
                Err(error) => {
                    daer_observe::warn!(daer_observe::EventCode::DaemonDnsTaskFailed,%error, "dns server task did not finish")
                }
            }
        }
    }
}

/// Prints the preflight report and returns, changing nothing.
///
/// This is the unprivileged gate (ADR-0029). It builds the generation the daemon would
/// serve, validates the compiled object against the ABI, computes the runtime parameter and
/// reads the capabilities — none of which binds a port, creates a device, writes a sysctl,
/// installs a route or calls `bpf()`.
///
/// # Errors
///
/// Returns when the configuration does not compile, or when an object was requested and is
/// invalid. Both are things a preflight is supposed to catch, so they are errors rather than
/// warnings: a dry run that reports a broken object and exits zero is the failure mode this
/// exists to prevent.
async fn report_plan(
    loaded: &daer_config::Config,
    rule_providers: &std::sync::Arc<daer_routing::RuleProviderPool>,
    options: &RunOptions,
    lan: &[String],
    wan: &[String],
) -> anyhow::Result<()> {
    let router_options = RouterOptions::for_config(&options.config)
        .with_rule_providers(Some(std::sync::Arc::clone(rule_providers)));
    let object = resolve_object_path(&options.object);
    let object_arg = (!options.no_datapath).then_some(object.as_path());

    let plan = preflight::plan(loaded, &router_options, lan, wan, object_arg)
        .map_err(|error| anyhow::anyhow!("{}", error.source))?;

    daer_observe::info!(
        daer_observe::EventCode::DryRunReport,
        stage = "preflight",
        "--dry-run: nothing is bound, created or attached; this is a report only"
    );

    daer_observe::info!(daer_observe::EventCode::DryRunConfigCompiles,
        generation = %plan.generation.describe(),
        rules = plan.generation.rules(),
        "configuration compiles"
    );

    // The tier is a performance property with a large blast radius (ADR-0005/ADR-0011), and
    // before this line it was only discoverable from a running daemon's log.
    match preflight::kernel_tier(&plan) {
        preflight::KernelTier::Equivalent => daer_observe::info!(
            daer_observe::EventCode::DryRunKernelEquivalent,
            generation = %plan.generation.describe(),
            "kernel policy: equivalent — the datapath reproduces userspace's verdict for every flow"
        ),
        preflight::KernelTier::Partitioned { reasons } => daer_observe::info!(
            daer_observe::EventCode::DryRunKernelPartitioned,
            generation = %plan.generation.describe(),
            reasons = %reasons.join("; "),
            "kernel policy: partitioned — prefix rules execute in the kernel; the deferral \
             gate hands the suffix to the control plane"
        ),
        preflight::KernelTier::Deferred { reasons } => daer_observe::warn!(
            daer_observe::EventCode::DryRunKernelDeferral,
            generation = %plan.generation.describe(),
            reasons = %reasons.join("; "),
            "kernel policy: full deferral — every flow is handed to the control plane"
        ),
    }

    let param = preflight::planned_param(plan.socket_mark);
    daer_observe::info!(daer_observe::EventCode::DryRunListen,
        udp_reject = options.udp_reject,
        so_mark = ?plan.socket_mark,
        control_plane_pid = param.control_plane_pid,
        "would listen for redirected flows"
    );
    daer_observe::info!(
        daer_observe::EventCode::DryRunInterfaces,
        lan = ?plan.lan,
        wan = ?plan.wan,
        "would attach to these interfaces"
    );

    if options.no_datapath {
        daer_observe::warn!(
            daer_observe::EventCode::DryRunNoDatapath,
            "--no-datapath: the kernel object would not be loaded or attached"
        );
    } else if let Some(report) = &plan.object {
        daer_observe::info!(daer_observe::EventCode::DryRunObjectValid,
            object = %report.path.display(),
            maps = report.detail.maps,
            programs = report.detail.programs,
            "datapath object is valid: names, sections and BTF func_info match the ABI"
        );
    } else if let Some(error) = &plan.object_error {
        anyhow::bail!("datapath object is not usable: {error}");
    }

    let (device, peer) = preflight::device_pair_present();
    let pair_state = if device || peer {
        "an existing device pair would be removed and a fresh pair created"
    } else {
        "the device pair would be created"
    };
    daer_observe::info!(
        daer_observe::EventCode::DryRunPairState,
        device_present = device,
        peer_present = peer,
        state = %pair_state,
        "{pair_state}"
    );

    match preflight::privileged_blocker(plan.capabilities, options.udp_reject) {
        None => daer_observe::info!(
            daer_observe::EventCode::DryRunCapabilitiesPresent,
            "capabilities present: `daer run` would bind, create the pair and attach here"
        ),
        Some(reason) => {
            daer_observe::warn!(daer_observe::EventCode::DryRunPrivilegedSkipped,%reason, "the privileged phase would not run here")
        }
    }

    daer_observe::info!(
        daer_observe::EventCode::DryRunComplete,
        "--dry-run: report complete, nothing was changed"
    );
    Ok(())
}

/// A generation value that is fresh for every daemon start.
///
/// The datapath stores it in every `conn_state` entry and compares it before inheriting a
/// cached routing decision. The map is pinned by name, so a constant value would let an
/// entry from a previous process survive a restart and reject the next connection on the
/// same five-tuple as a mid-stream SYN.
fn fresh_datapath_generation() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    datapath_generation_from(std::process::id(), nanos)
}

/// The pure half of [`fresh_datapath_generation`], so the zero sentinel is testable.
fn datapath_generation_from(pid: u32, nanos: u32) -> u16 {
    (((pid ^ nanos) & 0xffff) as u16).max(1)
}

/// Attaches the datapath to the ingress prepared before the listeners were bound.
async fn attach(
    bound: &BoundListeners,
    options: &RunOptions,
    lan: &[String],
    wan: &[String],
    so_mark: Option<u32>,
    kernel_policy: &daer_routing::Policy,
) -> anyhow::Result<daer_control::datapath::Attached> {
    let ingress = bound
        .ingress()
        .ok_or_else(|| anyhow::anyhow!("the datapath has no private ingress to attach to"))?;
    let object_path = resolve_object_path(&options.object);
    if !object_path.exists() {
        return Err(anyhow::anyhow!(
            "datapath object {} does not exist; build it with `cargo xtask ebpf`, or run with \
             --no-datapath to serve without it",
            options.object.display()
        ));
    }

    let param = daer_ebpf::RuntimeParam {
        // The datapath checks this pid to tell its own traffic from a client's; a wrong
        // value makes daer proxy itself. `std::process::id` is the running pid.
        control_plane_pid: std::process::id(),
        device_ifindex: ingress.device_ifindex,
        netns_id: 0,
        peer_mac: ingress.peer_mac,
        feedback_port: if options.udp_reject {
            daer_primitives::net::HTTPS_PORT
        } else {
            0
        },
        // `redirect_peer` needs a kernel new enough to have `bpf_redirect_peer`; the object
        // carries a probe for it, and leaving it off is the safe default that still works.
        use_redirect_peer: false,
        has_bpf_get_current_task: true,
        // `conn_state_map` is pinned across daemon restarts. A constant generation made
        // every previous run's ACTIVE entries look like they belonged to this run, so a
        // reused five-tuple was refused as a mid-stream SYN rebind (and then passed
        // through without routing) forever. A fresh value per start invalidates them.
        datapath_generation: fresh_datapath_generation(),
        // The same value the generation's dialers carry: the datapath compares this against
        // `skb->mark` to recognise daer's own traffic, so a mismatch makes daer proxy itself.
        socket_mark: so_mark.unwrap_or(0),
    };

    // The listeners come from the bound ingress rather than being assembled here: the UDP fd
    // is part of the same contract, and a datapath attached without it drops every datagram
    // it redirects.
    let listeners = bound
        .listeners()
        .map_err(|reason| anyhow::anyhow!("cannot attach the datapath: {reason}"))?;
    let ebpf = datapath::attach(
        &object_path,
        &param,
        lan,
        wan,
        listeners,
        kernel_policy,
        ingress,
    )
    .map_err(|error| anyhow::anyhow!("cannot attach the datapath: {error}"))?;
    daer_observe::info!(daer_observe::EventCode::DaemonDatapathAttached,
        port = bound.port(),
        namespace = ingress.namespace.name(),
        device = DEVICE,
        peer = PEER,
        ?lan,
        ?wan,
        object = %object_path.display(),
        "datapath attached: redirected flows will be proxied"
    );
    Ok(ebpf)
}

pub fn resolve_object_path(path: &Path) -> PathBuf {
    resolve_object_path_in(path, INSTALLED_OBJECT_PATHS)
}

/// Where a packaged installation puts the datapath object.
const INSTALLED_OBJECT_PATHS: [&str; 3] = [
    "/usr/lib/daer/datapath.bpf.o",
    "/usr/local/lib/daer/datapath.bpf.o",
    "/usr/share/daer/datapath.bpf.o",
];

/// [`resolve_object_path`] with the search path injected.
///
/// Split out because the public form reads the host's `/usr/lib`, which makes a test of
/// "no candidate exists" pass or fail depending on what the machine has installed. That is
/// the definition of a test that cannot be trusted: it was green on a clean checkout and red
/// on any box with a packaged daer.
fn resolve_object_path_in(
    path: &Path,
    candidates: impl IntoIterator<Item = impl AsRef<Path>>,
) -> PathBuf {
    if path.exists() {
        return path.to_path_buf();
    }
    // If the path was the default relative path and does not exist in the working directory,
    // look in standard system-wide installation locations before failing.
    for candidate in candidates {
        let candidate = candidate.as_ref();
        if candidate.exists() {
            return candidate.to_path_buf();
        }
    }
    path.to_path_buf()
}

/// The internal socket mark every privileged run applies to daer's own sockets.
///
/// One definition in `daer-primitives`: `0x6461_6572` is the ASCII bytes `daer`.
pub use daer_primitives::consts::DEFAULT_SOCKET_MARK;

#[cfg(unix)]
struct Signals {
    hangup: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
    sigusr1: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn install() -> anyhow::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            hangup: signal(SignalKind::hangup()).context("cannot install a SIGHUP handler")?,
            terminate: signal(SignalKind::terminate())
                .context("cannot install a SIGTERM handler")?,
            interrupt: signal(SignalKind::interrupt())
                .context("cannot install a SIGINT handler")?,
            sigusr1: signal(SignalKind::user_defined1())
                .context("cannot install a SIGUSR1 handler")?,
        })
    }
}

/// The daemon state the signal/reload loop needs.
///
/// Grouped rather than passed one by one because the loop hands the same objects to the
/// serving future, `reload` and the provider-refresh path. A separate argument list is how one
/// of those paths would eventually be given a stale generation or a second notifier.
struct ServeInputs<'a> {
    #[cfg(unix)]
    signals: Signals,
    daemon: &'a Daemon,
    config: &'a daer_config::Config,
    options: &'a RunOptions,
    router_options: &'a RouterOptions,
    ebpf: Option<&'a daer_control::datapath::Attached>,
    health: &'a mut HealthScheduler,
    resolved_pool: &'a RuleProviderPool,
    notifier: &'a Notifier,
    dns: Option<&'a mut DnsHandle>,
    ipc: Arc<crate::ipc::server::IpcContext>,
    reload_rx: tokio::sync::mpsc::Receiver<crate::ipc::server::ReloadCommand>,
    socket_config: SocketConfig,
}

/// Serves until a signal, reloading on `SIGHUP`, `daemon.reload`, or provider refresh interval.
async fn serve_until_signal(inputs: ServeInputs<'_>) -> anyhow::Result<()> {
    let ServeInputs {
        #[cfg(unix)]
            signals:
            Signals {
                mut hangup,
                mut terminate,
                mut interrupt,
                mut sigusr1,
            },
        daemon,
        config,
        options,
        router_options,
        ebpf,
        health,
        resolved_pool,
        notifier,
        mut dns,
        ipc,
        mut reload_rx,
        socket_config,
    } = inputs;
    let serve = daemon.serve(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    });
    tokio::pin!(serve);

    // Signal handlers exist and the serving future is constructed before the unit is declared
    // ready: a SIGTERM arriving immediately after `READY=1` must stop the daemon normally, not
    // hit the default disposition.
    if options.no_datapath {
        notifier.ready("serving without the kernel datapath (nothing is proxied)");
    } else {
        notifier.ready("serving; the kernel datapath is attached");
    }
    daer_observe::info!(daer_observe::EventCode::DaemonReady,
        run_id = %daemon.ids.run_id(),
        generation = %daemon.generation().id(),
        datapath = daemon.datapath.is_attached(),
        port = daemon.port,
        namespace = daemon.ingress().map(|ingress| ingress.namespace.name()),
        so_mark = ?router_options.so_mark,
        "daemon ready"
    );
    // systemd arms the watchdog when `READY=1` arrives, so the pings start after that.
    let _watchdog = notifier.watchdog_handle();

    // The pool the refresh path mutates. It starts as the pool the loader produced, so a
    // provider refreshed before any change is compared against the rules actually in use.
    let mut provider_pool = resolved_pool.clone();

    // The wake-up cadence is the *shortest* declared interval, because waking less often would
    // make a provider miss its own deadline (ADR-0037). Which providers a wake-up actually
    // serves is decided per provider by `ProviderSchedule::due`, not by this timer.
    let mut schedule = ProviderSchedule::from_config(config);
    let mut last_refresh: HashMap<String, Instant> = HashMap::new();
    let mut provider_ticker = schedule.min_interval().map(tokio::time::interval);
    if let Some(ticker) = &mut provider_ticker {
        ticker.reset();
    }
    // The live socket and crash fallback share each periodic sample.
    let mut state_ticker = tokio::time::interval(Duration::from_secs(5));
    state_ticker.reset();
    state_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        #[cfg(unix)]
        tokio::select! {
            result = async {
                match dns.as_deref_mut() {
                    Some(server) => server.tasks.join_next().await,
                    None => std::future::pending().await,
                }
            } => {
                notifier.stopping("required DNS listener stopped");
                result.context("missing DNS tasks")?.context("DNS task failed")?.context("DNS listener failed")?;
                anyhow::bail!("DNS listener stopped unexpectedly");
            }
            result = &mut serve => {
                if result.is_err() { notifier.stopping("required relay stopped"); }
                result.map_err(|error| anyhow::anyhow!("the accept loop stopped: {error}"))?;
                // Live flows are owned by the supervisor, not by the loop. When an operator
                // explicitly asks for a grace period (`--shutdown-timeout > 0`), wait up to
                // that bound before cancelling them. With the default of 0 (ADR-0066), exit
                // immediately so `systemctl restart` does not blackhole new connections while
                // waiting on long-lived multiplexed streams; zero-downtime config reloads use
                // `SIGHUP` (`systemctl reload`).
                if options.shutdown_timeout.is_zero() {
                    notifier.stopping("stopping; detaching datapath");
                } else {
                    notifier.stopping("stopping the listener; draining live flows");
                    notifier.extend_timeout(
                        options
                            .shutdown_timeout
                            .saturating_add(std::time::Duration::from_secs(5)),
                    );
                }
                let drained = drain(daemon, options.shutdown_timeout).await;
                daemon.supervisor.begin_shutdown();
                let stats = daemon.stats();
                daer_observe::info!(daer_observe::EventCode::DaemonShutdown,
                    drained,
                    in_flight = daemon.supervisor.in_flight(),
                    accepted = stats.accepted,
                    rejected = stats.rejected,
                    failed = stats.failed,
                    exhausted = stats.exhausted,
                    panicked = stats.panicked,
                    "shutdown complete"
                );
                return Ok(());
            }
            _ = sigusr1.recv() => {
                match crate::incident::capture(
                    "sigusr1",
                    serde_json::json!({"run_id": daemon.ids.run_id().to_string()}),
                ) {
                    Ok(path) => {
                        let incident_id = path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or("unknown")
                            .to_owned();
                        daer_observe::warn!(
                            daer_observe::EventCode::IncidentCapture,
                            incident_id = %incident_id,
                            trigger = "sigusr1",
                            path = %path.display(),
                            events = crate::incident::EVENT_LOG_PATH,
                            redaction = "incident-v1",
                            "incident bundle captured"
                        );
                    }
                    Err(error) => {
                        daer_observe::warn!(
                            daer_observe::EventCode::IncidentCaptureFailed,
                            trigger = "sigusr1",
                            %error,
                            "incident bundle could not be written"
                        );
                    }
                }
            }
            _ = hangup.recv() => {
                notifier.reloading();
                let outcome = reload_all(
                    daemon,
                    options,
                    router_options,
                    ebpf,
                    health,
                    &ipc,
                    socket_config.clone(),
                )
                .await;
                if let Ok((_, reloaded_pool)) = outcome {
                    notifier.ready("reloaded; serving the new generation");
                    provider_pool = reloaded_pool;
                    refresh_provider_cadence(
                        options,
                        &mut schedule,
                        &mut provider_ticker,
                        &mut last_refresh,
                    );
                } else {
                    notifier.ready("reload rejected; the previous generation is still serving");
                }
            }
            Some(cmd) = reload_rx.recv() => {
                daer_observe::info!(
                    daer_observe::EventCode::IpcReloadRequested,
                    scope = ?cmd.scope,
                    peer_uid = cmd.peer_uid,
                    peer_pid = cmd.peer_pid,
                    "daemon reload requested via admin socket"
                );
                let reply = match cmd.scope {
                    daer_ipc::ReloadScope::All => {
                        notifier.reloading();
                        match reload_all(
                            daemon,
                            options,
                            router_options,
                            ebpf,
                            health,
                            &ipc,
                            socket_config.clone(),
                        )
                        .await
                        {
                            Ok((report, reloaded_pool)) => {
                                notifier.ready("reloaded; serving the new generation");
                                provider_pool = reloaded_pool;
                                refresh_provider_cadence(
                                    options,
                                    &mut schedule,
                                    &mut provider_ticker,
                                    &mut last_refresh,
                                );
                                Ok(report)
                            }
                            Err(error) => {
                                notifier.ready(
                                    "reload rejected; the previous generation is still serving",
                                );
                                Err(error)
                            }
                        }
                    }
                    daer_ipc::ReloadScope::RuleProviders => {
                        let all_tags: Vec<String> = schedule
                            .entries()
                            .iter()
                            .map(|entry| entry.name.clone())
                            .collect();
                        refresh_provider_tags(
                            all_tags,
                            &mut last_refresh,
                            &mut provider_pool,
                            ProviderRefreshContext {
                                options,
                                router_options,
                                daemon,
                                ebpf,
                                health,
                                ipc: &ipc,
                            },
                        )
                        .await
                    }
                };
                let _ = cmd.reply.send(reply);
            }
            _ = state_ticker.tick() => {
                write_state_file(&ipc);
            }
            _ = async {
                match &mut provider_ticker {
                    Some(ticker) => ticker.tick().await,
                    None => std::future::pending().await,
                }
            } => {
                let due: Vec<String> = schedule
                    .due(|tag| last_refresh.get(tag).map(Instant::elapsed))
                    .iter()
                    .map(|entry| entry.name.clone())
                    .collect();
                if !due.is_empty() {
                    let _ = refresh_provider_tags(
                        due,
                        &mut last_refresh,
                        &mut provider_pool,
                        ProviderRefreshContext {
                            options,
                            router_options,
                            daemon,
                            ebpf,
                            health,
                            ipc: &ipc,
                        },
                    )
                    .await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let result = (&mut serve).await;
            result.map_err(|error| anyhow::anyhow!("the accept loop stopped: {error}"))?;
            return Ok(());
        }
    }
}

/// Refreshes only the providers whose own interval has elapsed, and rebuilds the routing
/// generation only when their rule content actually changed (ADR-0037).
///
/// # Why this is not just `reload()`
///
/// `reload()` re-resolves everything, including node subscriptions, and unconditionally swaps
/// the routing generation. Doing that on a timer re-fetched node subscriptions that declare no
/// cadence of their own, and discarded every measured node latency — plus restarted health
/// probes — for providers that answered `304 Not Modified`. This path keeps the running
/// generation when the content is identical and never touches subscriptions.
/// The daemon state a provider refresh publishes into.
///
/// Grouped rather than passed one by one: the refresh path and `reload` must hand the same
/// objects to `publish_generation`/`health.restart`, and a separate argument list is where a
/// future call site would silently pass a stale generation.
struct ProviderRefreshContext<'a> {
    options: &'a RunOptions,
    router_options: &'a RouterOptions,
    daemon: &'a Daemon,
    ebpf: Option<&'a daer_control::datapath::Attached>,
    health: &'a mut HealthScheduler,
    ipc: &'a crate::ipc::server::IpcContext,
}

fn refresh_provider_cadence(
    options: &RunOptions,
    schedule: &mut ProviderSchedule,
    provider_ticker: &mut Option<tokio::time::Interval>,
    last_refresh: &mut HashMap<String, Instant>,
) {
    match daer_config::load(&options.config) {
        Ok(reloaded) => {
            *schedule = ProviderSchedule::from_config(&reloaded.config);
            *provider_ticker = schedule.min_interval().map(tokio::time::interval);
            if let Some(ticker) = provider_ticker {
                ticker.reset();
            }
            last_refresh.clear();
        }
        Err(error) => {
            daer_observe::warn!(
                daer_observe::EventCode::ProviderCadenceRereadFailed,
                %error,
                "could not re-read the provider cadence; keeping the previous schedule"
            );
        }
    }
}

async fn refresh_provider_tags(
    due: Vec<String>,
    last_refresh: &mut HashMap<String, Instant>,
    pool: &mut RuleProviderPool,
    context: ProviderRefreshContext<'_>,
) -> Result<daer_ipc::DaemonReloadResult, daer_ipc::ErrorBody> {
    let ProviderRefreshContext {
        options,
        router_options,
        daemon,
        ebpf,
        health,
        ipc,
    } = context;
    let current_gen = daemon.generation();
    if due.is_empty() {
        return Ok(daer_ipc::DaemonReloadResult {
            scope: daer_ipc::ReloadScope::RuleProviders,
            reloaded: false,
            previous: current_gen.id().to_string(),
            generation: current_gen.id().to_string(),
            routing_changed: false,
            build_time_ms: 0,
            rules: current_gen.rules(),
            groups: current_gen.groups(),
            elections: current_gen.elections(),
            nodes: current_gen.nodes(),
            warnings: Vec::new(),
        });
    }

    // Read the declarations from disk without the network: a provider refresh must not turn
    // into a subscription fetch just because it needed to know a URL.
    let config = match daer_config::load(&options.config) {
        Ok(loaded) => loaded.config,
        Err(error) => {
            daer_observe::error!(daer_observe::EventCode::ProviderRefreshSkipped,%error, "rule provider refresh skipped: the configuration does not load");
            return Err(daer_ipc::ErrorBody::new(
                daer_ipc::ErrorCode::ReloadRejected,
                format!("rule provider refresh skipped: {error}"),
            ));
        }
    };
    let directory = options
        .config
        .parent()
        .map_or_else(|| Path::new(".").to_path_buf(), Path::to_path_buf);
    let mark = router_options.so_mark;
    let socket_config = match mark {
        Some(mark) => SocketConfig::default().with_mark(mark),
        None => SocketConfig::default(),
    };

    let mut changed = false;
    let mut staged = pool.clone();
    let now_ms = crate::ipc::now_ms();
    for tag in due {
        last_refresh.insert(tag.clone(), Instant::now());
        let Some(provider) = config
            .rule_provider
            .iter()
            .find(|provider| provider.name == tag)
        else {
            daer_observe::debug!(daer_observe::EventCode::ProviderRemoved,%tag, "rule provider no longer declared; nothing to refresh");
            continue;
        };

        let current = staged.get(&tag).map(std::sync::Arc::as_ref);
        let refreshed = refresh_rule_provider(
            provider,
            &directory,
            current,
            DEFAULT_REFRESH_TIMEOUT,
            socket_config.clone(),
        )
        .await;
        match refreshed.outcome {
            RefreshOutcome::Changed => {
                if let Some(set) = refreshed.set {
                    let domains = set.domain_patterns();
                    let ips = set.v4_intervals().len() + set.v6_intervals().len();
                    staged.insert(tag.clone(), set);
                    changed = true;
                    update_provider_asset(ipc, &tag, "network", Some((domains, ips)), now_ms, None);
                }
                daer_observe::info!(daer_observe::EventCode::ProviderUpdated,%tag, "rule provider updated");
            }
            RefreshOutcome::Unchanged => {
                update_provider_asset(ipc, &tag, "unchanged", None, now_ms, None);
                daer_observe::debug!(daer_observe::EventCode::ProviderUnchanged,%tag, "rule provider unchanged");
            }
            RefreshOutcome::Failed => {
                let err_text = refreshed.error.as_deref().unwrap_or("unknown");
                update_provider_asset(ipc, &tag, "failed", None, now_ms, Some(err_text.to_owned()));
                daer_observe::warn!(daer_observe::EventCode::ProviderRefreshFailed,
                    %tag,
                    error = err_text,
                    error_code = %daer_observe::diagnostic::codes::PROVIDER_FETCH,
                    "rule provider refresh failed; keeping the running rule set"
                );
            }
        }
    }

    if !changed {
        return Ok(daer_ipc::DaemonReloadResult {
            scope: daer_ipc::ReloadScope::RuleProviders,
            reloaded: false,
            previous: current_gen.id().to_string(),
            generation: current_gen.id().to_string(),
            routing_changed: false,
            build_time_ms: 0,
            rules: current_gen.rules(),
            groups: current_gen.groups(),
            elections: current_gen.elections(),
            nodes: current_gen.nodes(),
            warnings: Vec::new(),
        });
    }

    let republished_options = router_options
        .clone()
        .with_rule_providers(Some(std::sync::Arc::new(staged.clone())));
    match daemon.reload_report(&config, &republished_options) {
        Ok(report) => {
            *pool = staged;
            daemon.generation().router().reconcile_overrides();
            publish_generation(daemon, ebpf);
            health.restart(daemon);
            daer_observe::info!(
                daer_observe::EventCode::ProviderRefreshPublished,
                providers = pool.len(),
                "rule provider refresh published a new generation"
            );
            Ok(daer_ipc::DaemonReloadResult {
                scope: daer_ipc::ReloadScope::RuleProviders,
                reloaded: true,
                previous: report.previous.to_string(),
                generation: report.generation.to_string(),
                routing_changed: report.routing_changed,
                build_time_ms: u64::try_from(report.build_time.as_millis()).unwrap_or(u64::MAX),
                rules: report.rules,
                groups: report.groups,
                elections: report.elections,
                nodes: report.nodes,
                warnings: report.warnings,
            })
        }
        Err(error) => {
            daer_observe::error!(daer_observe::EventCode::ProviderRefreshRejected,%error, "refresh rejected; the running generation is unchanged");
            Err(daer_ipc::ErrorBody::new(
                daer_ipc::ErrorCode::ReloadRejected,
                error.to_string(),
            ))
        }
    }
}

fn update_provider_asset(
    ipc: &crate::ipc::server::IpcContext,
    name: &str,
    source: &str,
    counts: Option<(usize, usize)>,
    ts_ms: u64,
    error: Option<String>,
) {
    let mut assets = ipc.assets.write().unwrap_or_else(|err| err.into_inner());
    if let Some(entry) = assets
        .rule_providers
        .iter_mut()
        .find(|entry| entry.name == name)
    {
        entry.source = source.to_owned();
        entry.refreshed_at_ms = Some(ts_ms);
        entry.last_error = error;
        if let Some((domains, ips)) = counts {
            entry.domain_count = domains;
            entry.ip_count = ips;
        }
    }
}

/// Publishes the current generation to the kernel datapath, when one is attached.
///
/// Shared by `reload` and the provider refresh so the two paths cannot disagree about what
/// "publishing a policy" means.
fn publish_generation(daemon: &Daemon, ebpf: Option<&daer_control::datapath::Attached>) {
    let Some(attached) = ebpf else {
        return;
    };
    let generation = daemon.generation();
    let router = generation.router();
    let gen_id = u16::try_from(generation.id().get()).unwrap_or(u16::MAX);
    // The publish runs inside the observer's own lock: `AyaWriter` needs `&mut Ebpf`, which
    // only the owner of the object can hand out.
    let published = attached
        .with_ebpf(|object| datapath::republish_policy(object, gen_id, &router.kernel_policy()));
    match published {
        Ok(Ok(())) => {}
        Ok(Err(error)) => daer_observe::error!(daer_observe::EventCode::DatapathRepublishFailed,
            generation = %generation.id(),
            %error,
            "republishing kernel policy failed; kernel will use previous slot"
        ),
        Err(reason) => {
            daer_observe::error!(daer_observe::EventCode::DatapathObjectMissing,%reason, "cannot reach the datapath object")
        }
    }
}

/// Resolves the interfaces, waiting for a default route when the configuration allows it.
///
/// # Why waiting is the default
///
/// A daemon started by systemd (`After=network-online.target`) can still reach `main` before
/// DHCP has installed a default route, and exiting at that point leaves the service down until
/// someone notices — which is the failure `disable-waiting-network = false` exists to prevent.
/// The wait is bounded: two minutes, with a line every five seconds so an operator watching the
/// journal sees progress rather than a hang.
///
/// `disable-waiting-network = true` skips all of it: a box with a static route wants to learn
/// about a configuration mistake immediately, not after two minutes.
///
/// # Errors
///
/// Returns the resolution failure when waiting is disabled or the budget is exhausted, and always
/// when `wan-interface` is an empty list — an empty list is a configuration error, not an
/// environment one, so waiting cannot fix it.
async fn wait_for_interfaces(
    lan: &[String],
    wan: &WanInterface,
    wait: bool,
) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    if wan.is_empty() {
        return Err(anyhow::anyhow!(
            "wan-interface is empty: daer cannot know which interface carries \
             proxied traffic. Set it to \"auto\" or list the interface names"
        ));
    }

    const BUDGET: Duration = Duration::from_secs(120);
    const TICK: Duration = Duration::from_secs(5);

    let started = std::time::Instant::now();
    loop {
        match resolve_interfaces(lan, wan) {
            Ok((lan, wan)) if !wan.is_empty() => {
                return Ok((lan, wan));
            }
            Ok((_, wan)) => {
                // `auto` resolved to nothing: there is no default route yet.
                if !wait || started.elapsed() >= BUDGET {
                    return Err(anyhow::anyhow!(
                        "no interface carries a default route (wan resolved to {wan:?}); set \
                         wan-interface to \"auto\", list the interface names, or wait \
                         for the network"
                    ));
                }
                daer_observe::info!(
                    daer_observe::EventCode::DaemonWaitingRoute,
                    waited_ms = started.elapsed().as_millis(),
                    disable_waiting_network = false,
                    "waiting for a default route (disable-waiting-network = false)"
                );
            }
            Err(reason) => {
                if !wait || started.elapsed() >= BUDGET {
                    return Err(anyhow::anyhow!("interfaces: {reason}"));
                }
                daer_observe::info!(daer_observe::EventCode::DaemonWaitingInterfaces,%reason, "waiting for the interfaces to come up");
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

/// Starts health scheduling against the generation that is serving right now.
///
/// Returns a [`HealthScheduler`] whose [`HealthScheduler::restart`] re-spawns the probes
/// against a new generation. That is the ADR-0006 invariant: the scheduler holds the router
/// it probes, so a reload must hand it the new one rather than leave it measuring a
/// generation nothing routes to. The old code started the scheduler once at startup and
/// never restarted it, so after the first `SIGHUP` the new generation's groups received no
/// probes at all and a latency policy silently stopped selecting.
fn start_health(daemon: &Daemon) -> HealthScheduler {
    let mut scheduler = HealthScheduler::default();
    scheduler.restart(daemon);
    scheduler
}

/// The live health-probe task, replaceable on reload.
///
/// # Why the handle is held
///
/// Dropping a `JoinHandle` detaches the task rather than aborting it, so the old code leaked
/// a scheduler per reload. Stopping it explicitly is what keeps exactly one scheduler
/// running, and it is why this type owns the shutdown sender.
#[derive(Debug, Default)]
struct HealthScheduler {
    current: Option<(
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    )>,
}

impl HealthScheduler {
    /// Stops whatever is running and starts probes for `daemon`'s current generation.
    fn restart(&mut self, daemon: &Daemon) {
        self.stop();
        let generation = daemon.generation();
        let interval = daemon.health_interval();
        let (stop, watch) = tokio::sync::watch::channel(false);
        // The election targets carry their own probe settings; the scheduler takes only
        // the router and derives the shortest tick from them.
        let handle = daer_control::spawn_health_scheduler(
            generation.router_arc(),
            Arc::clone(&daemon.ids),
            watch,
        );
        match handle {
            Some(handle) => {
                daer_observe::info!(daer_observe::EventCode::DaemonHealthStarted,
                    interval_ms = interval.as_std().map(|i| i.as_millis()).unwrap_or(0),
                    generation = %generation.describe(),
                    "health scheduling started: node selection can measure latency"
                );
                self.current = Some((stop, handle));
            }
            None => {
                let reason = if interval.as_std().is_none_or(|d| d.is_zero()) {
                    "check-interval is zero"
                } else {
                    "no node has a measurable address"
                };
                daer_observe::debug!(
                    daer_observe::EventCode::DaemonHealthDisabled,
                    probes = 0usize,
                    reason,
                    "health scheduling not started (no enabled, measurable targets)"
                );
            }
        }
    }

    /// Stops the running scheduler, waiting for its task to finish.
    ///
    /// Waiting matters: a probe in flight holds sockets to nodes, and leaving it running
    /// while a new scheduler starts would double the probe load for a moment. The wait is
    /// bounded by the task observing its watch channel.
    fn stop(&mut self) {
        let Some((stop, handle)) = self.current.take() else {
            return;
        };
        let _ = stop.send(true);
        // `abort` rather than awaiting the handle: this runs inside a synchronous reload
        // path, and the scheduler's own loop exits on the watch channel. Aborting only
        // matters for a probe already in flight, which is exactly what should be cut short.
        handle.abort();
    }
}

/// Re-reads the configuration and publishes it, reporting what happened.
/// Reloads on `SIGHUP`, keeping the running generation when anything fails.
///
/// # Why this is `async` and must stay that way
///
/// It used to be a synchronous function that called `super::block_on(...)` to re-run the shared
/// loader. `block_on` builds a runtime and calls `Runtime::block_on`, and this function is
/// called from inside `daemon.serve`'s `select!` — i.e. from inside the multi-threaded runtime.
/// Tokio refuses that outright ("Cannot start a runtime from within a runtime"), so the *first*
/// `SIGHUP` panicked the daemon in its main task: the accept loop stopped, the process printed a
/// panic and exited, and every in-flight flow died with it. Reload is the one operation an
/// operator reaches for to avoid a restart, so it failing by aborting the process is the worst
/// possible shape for this bug.
///
/// Awaiting the loader directly is the fix and the compile-time guarantee: `load_resolved` is
/// `async`, so nothing here can block a worker again without the compiler objecting.
///
/// # What a reload does *not* do
///
/// It runs inside the signal loop, so the accept loop is not polled while it awaits. A
/// subscription fetch with a slow endpoint (the loader's budget is 20 s) therefore delays new
/// accepts for up to that long: the kernel keeps the connections in the listener's backlog and
/// nothing is dropped, but they are not served until the reload finishes. Moving it to a spawned
/// task would fix the latency and is the right shape once reload also republishes kernel state
/// under a lock — that is tracked in `docs/dev/roadmap.md` §2.5, together with the 1000-reload
/// soak that would measure it.
async fn reload_all(
    daemon: &Daemon,
    options: &RunOptions,
    router_options: &RouterOptions,
    ebpf: Option<&daer_control::datapath::Attached>,
    health: &mut HealthScheduler,
    ipc: &crate::ipc::server::IpcContext,
    socket_config: SocketConfig,
) -> Result<(daer_ipc::DaemonReloadResult, RuleProviderPool), daer_ipc::ErrorBody> {
    let loaded = match daer_control::load_resolved_with_socket_config(
        &options.config,
        DEFAULT_LOAD_TIMEOUT,
        socket_config,
    )
    .await
    {
        Ok(loaded) => loaded,
        Err(error) => {
            daer_observe::error!(
                daer_observe::EventCode::GenerationReloadRejected,
                generation = "pending",
                serving = %daemon.generation().describe(),
                %error,
                error_code = %daer_observe::diagnostic::codes::CONFIG_INVALID,
                "reload rejected; the running generation is unchanged"
            );
            return Err(daer_ipc::ErrorBody::new(
                daer_ipc::ErrorCode::ReloadRejected,
                error.to_string(),
            ));
        }
    };
    let next_assets = build_assets_status(
        &loaded.config,
        &loaded.subscriptions,
        &loaded.rule_providers.providers,
    );
    let reloaded_pool = loaded.rule_providers.pool.clone();
    let reloaded_options = router_options
        .clone()
        .with_rule_providers(Some(loaded.rule_providers.pool.clone()));
    match daemon.reload_report(&loaded.config, &reloaded_options) {
        Ok(report) => {
            daemon.generation().router().reconcile_overrides();
            publish_generation(daemon, ebpf);
            health.restart(daemon);
            *ipc.assets.write().unwrap_or_else(|err| err.into_inner()) = next_assets;
            let generation = daemon.generation();
            let mut warnings = loaded.warnings;
            warnings.extend(generation.warnings().iter().cloned());
            for warning in &warnings {
                daer_observe::warn!(daer_observe::EventCode::DaemonConfigWarning,%warning, "configuration warning");
            }
            let pool = std::sync::Arc::try_unwrap(reloaded_pool)
                .unwrap_or_else(|shared| (*shared).clone());
            Ok((
                daer_ipc::DaemonReloadResult {
                    scope: daer_ipc::ReloadScope::All,
                    reloaded: true,
                    previous: report.previous.to_string(),
                    generation: report.generation.to_string(),
                    routing_changed: report.routing_changed,
                    build_time_ms: u64::try_from(report.build_time.as_millis()).unwrap_or(u64::MAX),
                    rules: report.rules,
                    groups: report.groups,
                    elections: report.elections,
                    nodes: report.nodes,
                    warnings,
                },
                pool,
            ))
        }
        Err(error) => Err(daer_ipc::ErrorBody::new(
            daer_ipc::ErrorCode::ReloadRejected,
            error.to_string(),
        )),
    }
}

/// Default grace period for live flows on `SIGTERM`/`SIGINT` (ADR-0066).
///
/// Transparent proxies hold dozens of long-lived multiplexed streams (HTTP/2, WebSocket,
/// SSH) that never finish within a few seconds, and waiting with the eBPF datapath still
/// attached blackholes new connections while the accept loop is already stopped. Zero exits
/// immediately on restart; zero-downtime configuration and rule reloads use `SIGHUP`.
/// Operators who explicitly want a bounded drain can pass `--shutdown-timeout <SECONDS>`.
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 0;

/// Closes live flows politely on shutdown when `timeout` is non-zero.
///
/// When `timeout` is zero, returns immediately without arming a timer (`true` only when no
/// flow is in flight).
pub async fn drain(daemon: &Daemon, timeout: Duration) -> bool {
    daemon.supervisor.drain_within(timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datapath_generation_is_never_the_zero_sentinel() {
        // Zero is the map's uninitialized default and must not be a valid generation.
        assert_eq!(datapath_generation_from(0x1_0000, 0), 1);
        assert_ne!(datapath_generation_from(0x1234, 0x5678), 0);
        assert_ne!(datapath_generation_from(0x1234, 0x5678), 1);
    }

    #[test]
    fn default_shutdown_timeout_is_zero_for_fast_restarts() {
        // ADR-0066: restarts must not stall for seconds waiting on long-lived streams.
        assert_eq!(DEFAULT_SHUTDOWN_TIMEOUT_SECS, 0);
    }

    #[test]
    fn resolve_object_path_returns_existing_path() {
        let cargo_toml = Path::new("Cargo.toml");
        assert_eq!(resolve_object_path(cargo_toml), cargo_toml);
    }

    #[test]
    fn resolve_object_path_preserves_non_existing_when_no_candidates() {
        // An empty candidate list, not the host's `/usr/lib`: the assertion is about the
        // fallback, and a machine with a packaged daer must not change the answer.
        let non_existing = Path::new("/non/existing/datapath.bpf.o");
        assert_eq!(
            resolve_object_path_in(non_existing, std::iter::empty::<&Path>()),
            non_existing
        );
    }

    #[test]
    fn resolve_object_path_finds_the_first_existing_candidate() {
        let directory = std::env::temp_dir().join(format!("daer-object-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("creates the directory");
        let present = directory.join("datapath.bpf.o");
        std::fs::write(&present, b"x").expect("writes");
        let absent = directory.join("missing.o");
        assert_eq!(
            resolve_object_path_in(
                Path::new("/non/existing/datapath.bpf.o"),
                [&absent, &present]
            ),
            present
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}
