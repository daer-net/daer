// SPDX-License-Identifier: AGPL-3.0-only

//! The daemon: load the datapath, attach it, and serve.
//!
//! # What this connects
//!
//! Every part below already existed and was tested on its own; this module is the wiring
//! that was missing, and it is the difference between "a library of parts" and "a
//! transparent proxy":
//!
//! ```text
//!   config ──▶ Generations ──▶ Router ──┐
//!                                        ├──▶ serve(ingress, router) ──▶ relay ──▶ node
//!   datapath.bpf.o ──▶ load ──▶ attach tc ──┘
//! ```
//!
//! # The order is not arbitrary
//!
//! The kernel program must be attached **before** the listener accepts anything: attaching
//! first means the first flow of the system's life is proxied rather than passed through.
//!
//! The listener is bound before the program is attached, though, and that is deliberate:
//! the socket file descriptors go into `listen_socket_map`, so the sockets have to exist
//! before the program is loaded. Binding a socket does not accept from it.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use daer_config::{Config, WanInterface};

use daer_relay::relay::datagram::{
    DatagramService, DatagramStats as DatagramCounters, RelayOptions,
};
use daer_relay::{
    DatagramIngress, Decide, FlowFacts, RelayError, ServeStats, Supervisor,
    TransparentDatagramListener, TransparentListener, serve_parallel,
};

use crate::decide::{CompiledRouting, Router, RouterOptions};
use crate::flows::ActiveFlowRegistry;
use crate::generation::{Generations, ReloadError, ReloadReport};

/// What the datapath needs to know about this run.
///
/// Mirrors [`daer_ebpf::RuntimeParam`] but in daer's own vocabulary, so the control plane
/// does not have to spell the object's field names.
#[derive(Debug, Clone)]
pub struct DatapathSettings {
    /// Interfaces to attach the LAN-side programs to.
    pub lan_interfaces: Vec<String>,
    /// Interfaces to attach the WAN-side programs to.
    pub wan_interfaces: Vec<String>,
    /// Functionality that needs privileges the process does not have.
    pub allow_partial: bool,
}

/// What could not be wired, when running with reduced capability.
///
/// Returned rather than logged so a caller can decide: `daer run` refuses to start when
/// this is non-empty, while `daer run --no-datapath` reports it and serves anyway (which is
/// what makes the accept/relay path usable in a container without `CAP_NET_ADMIN`).
#[derive(Debug, Default, Clone)]
pub struct DatapathStatus {
    /// True when the kernel program is loaded and attached.
    pub attached: bool,
    /// Reasons the datapath is not attached.
    pub skipped: Vec<String>,
}

impl DatapathStatus {
    /// True when nothing was skipped, i.e. the kernel side is live.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.attached
    }
}

/// Aborts a spawned task when its owner is dropped or cancelled.
///
/// `JoinHandle` detaches on drop, so cancelling `Daemon::serve` (an aborted test, a reload
/// path that gives up, or a future dropped by its caller) used to leave the datagram relay
/// running on a listener nobody owned any more. That task kept polling the close-on-drop
/// socket path until the runtime shut down, which is a leak and, under an edge-triggered
/// readiness loop, a CPU spin. The guard makes cancellation reach the task.
struct AbortOnDrop<T> {
    task: tokio::task::JoinHandle<T>,
}

impl<T> AbortOnDrop<T> {
    fn new(task: tokio::task::JoinHandle<T>) -> Self {
        Self { task }
    }

    async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// TCP owns the stop signal. UDP runs independently and must remain alive until then.
async fn supervise<T>(
    tcp: impl std::future::Future<Output = Result<T, RelayError>>,
    udp: impl std::future::Future<Output = Result<(), RelayError>> + Send + 'static,
) -> Result<(), RelayError> {
    let mut task = AbortOnDrop::new(tokio::spawn(udp));
    tokio::select! {
        result = &mut task.task => {
            result.map_err(|err| RelayError::Relay(std::io::Error::other(err)))??;
            Err(RelayError::Relay(std::io::Error::other("UDP relay stopped unexpectedly")))
        }
        result = tcp => {
            task.stop().await;
            result.map(|_| ())
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn either_relay_failure_ends_supervision_but_shutdown_succeeds() {
    use std::future::{pending, ready};
    let failed = || {
        ready(Err::<(), _>(RelayError::Accept(std::io::Error::other(
            "injected",
        ))))
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert!(
            supervise(pending::<Result<(), _>>(), failed())
                .await
                .is_err()
        );
        assert!(
            supervise(pending::<Result<(), _>>(), ready(Ok(())))
                .await
                .is_err()
        );
        assert!(supervise(failed(), pending()).await.is_err());
        assert!(supervise(ready(Ok(())), pending()).await.is_ok());
    })
    .await
    .expect("failed relay must wake the supervisor");
}

/// A running daemon.
pub struct Daemon {
    /// The listener the kernel redirects into.
    pub listener: TransparentListener,
    /// The port it bound.
    pub port: u16,
    /// The configuration generations, swapped on reload.
    pub generations: Arc<Generations>,
    /// The process-wide correlation ID allocator.
    ///
    /// The listeners are the ingress boundary and allocate `FlowId`s from this allocator;
    /// keeping it on the daemon means the run ID and every flow/query ID share one namespace.
    pub ids: Arc<daer_observe::Ids>,
    /// Live flows, owned apart from the accept loop.
    pub supervisor: Supervisor,
    /// Active TCP flows and UDP sessions with routing metadata, shared across reloads.
    pub flows: Arc<ActiveFlowRegistry>,
    /// What the datapath could or could not do.
    pub datapath: DatapathStatus,
    /// The relay's counters, when the datagram half is running.
    ///
    /// Readable so a deployment can tell working UDP from silently dropped UDP: without a
    /// counter, "the client says UDP is broken" has no answer that is not a packet capture.
    pub datagram_stats: Option<Arc<DatagramCounters>>,
    /// The transparent UDP socket, when the datagram relay could be bound.
    ///
    /// `None` means the relay is not running, and that is a decision the daemon reports at
    /// `WARN`: a client that believes its UDP is tunnelled and gets silence instead has been
    /// lied to, which is worse than a refusal it can see (ADR-0006).
    pub datagrams: Option<Arc<dyn DatagramIngress>>,
    /// The private ingress and its host-side facts, when the listeners were bound inside it.
    ///
    /// This field owns the guard and is declared **after every socket**: Rust drops fields in
    /// declaration order, so the namespace is removed only after the listening sockets are
    /// closed. Keeping the whole [`crate::netns::PreparedIngress`] here, rather than only the
    /// namespace, means the attach step cannot use a different topology from the one the
    /// listeners were bound in.
    ingress: Option<crate::netns::PreparedIngress>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("port", &self.port)
            .field("datapath", &self.datapath)
            .finish_non_exhaustive()
    }
}

/// Creates UDP reply sockets on the ingress side of the namespace boundary.
///
/// The UDP outbound leg lives in the host, but the reply must be born where the original
/// destination is owned and must leave through `daer0peer`, exactly like a TCP listener
/// reply. `ReplySocketFactory` is the relay's seam for that; this type is the control
/// plane's implementation.
#[derive(Debug)]
struct IngressReplySockets {
    namespace: Arc<crate::netns::IngressNamespace>,
    socket_mark: Option<u32>,
}

impl daer_relay::inbound::ReplySocketFactory for IngressReplySockets {
    fn bind(&self, source: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        let namespace = Arc::clone(&self.namespace);
        let name = namespace.name().to_owned();
        let socket_mark = self.socket_mark;
        namespace
            .with(move || daer_relay::inbound::bind_reply_socket(source, socket_mark))
            .map_err(|error| {
                std::io::Error::other(format!(
                    "cannot enter {name} to bind a reply socket: {error}"
                ))
            })?
    }
}

/// Bound transparent TCP and UDP listeners, prior to publishing `gen1`.
///
/// Separating listener binding from [`Generations`] construction lets `daer run` bind the
/// transparent sockets inside `daer0ns`, attach the eBPF datapath (publishing those socket
/// fds into `listen_socket_map`), and then build `gen1` **once** with the live
/// [`crate::decide::KernelObserver`] already attached (ADR-0066).
pub struct BoundListeners {
    listener: TransparentListener,
    port: u16,
    ids: Arc<daer_observe::Ids>,
    datagrams: Option<Arc<dyn DatagramIngress>>,
    datagram_stats: Option<Arc<DatagramCounters>>,
    /// Declared after the sockets so Rust closes the listener fds before dropping `daer0ns`.
    ingress: Option<crate::netns::PreparedIngress>,
}

impl std::fmt::Debug for BoundListeners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundListeners")
            .field("port", &self.port)
            .field("has_datagrams", &self.datagrams.is_some())
            .finish_non_exhaustive()
    }
}

impl BoundListeners {
    /// Binds both TCP and UDP transparent sockets inside `ingress` (in a single `setns(2)`
    /// thread when a private ingress is present) or in the host namespace when `None`.
    ///
    /// # Errors
    ///
    /// Returns [`BindError::Ingress`] when the TCP listener cannot be bound. A UDP bind
    /// failure is logged at `WARN` so TCP proxying still works under `--no-datapath`;
    /// [`Self::listeners`] refuses datapath attachment if UDP sockets are missing.
    pub fn bind(
        ingress: Option<crate::netns::PreparedIngress>,
        socket_mark: Option<u32>,
    ) -> Result<Self, BindError> {
        let namespace = ingress
            .as_ref()
            .map(|ingress| Arc::clone(&ingress.namespace));
        let ids = Arc::new(daer_observe::Ids::new());

        // Bind both TCP and UDP sockets inside a single `setns(2)` thread so UDP shares the
        // ephemeral port chosen by TCP without spawning a second namespace thread.
        let (listener, datagrams_result) = match &namespace {
            Some(namespace) => {
                let handle = tokio::runtime::Handle::current();
                namespace
                    .with(move || {
                        let _entered = handle.enter();
                        let tcp = TransparentListener::bind_with_options(
                            Ipv4Addr::UNSPECIFIED,
                            socket_mark,
                        )?;
                        let port = tcp.port();
                        let udp = TransparentDatagramListener::bind_with_options(
                            Ipv4Addr::UNSPECIFIED,
                            port,
                            socket_mark,
                        );
                        Ok::<_, RelayError>((tcp, udp))
                    })
                    .map_err(|error| BindError::Ingress(RelayError::Socket(error)))?
                    .map_err(BindError::Ingress)?
            }
            None => {
                let tcp =
                    TransparentListener::bind_with_options(Ipv4Addr::UNSPECIFIED, socket_mark)
                        .map_err(BindError::Ingress)?;
                let port = tcp.port();
                let udp = TransparentDatagramListener::bind_with_options(
                    Ipv4Addr::UNSPECIFIED,
                    port,
                    socket_mark,
                );
                (tcp, udp)
            }
        };

        let listener = listener.with_ids(Arc::clone(&ids));
        let port = listener.port();
        let datagrams = match datagrams_result {
            Ok(listener) => {
                let listener = match &namespace {
                    Some(namespace) => listener.with_reply_factory(Arc::new(IngressReplySockets {
                        namespace: Arc::clone(namespace),
                        socket_mark,
                    })),
                    None => listener,
                }
                .with_ids(Arc::clone(&ids));
                Some(Arc::new(listener) as Arc<dyn DatagramIngress>)
            }
            Err(error) => {
                daer_observe::warn!(daer_observe::EventCode::DaemonUdpUnavailable,
                    %error,
                    port,
                    "the UDP relay is not running: datagrams will not be proxied \
                     (TCP is unaffected)"
                );
                None
            }
        };
        let datagram_stats = datagrams
            .as_ref()
            .map(|_| Arc::new(DatagramCounters::default()));
        Ok(Self {
            listener,
            port,
            ids,
            datagrams,
            datagram_stats,
            ingress,
        })
    }

    /// The bound transparent port shared by TCP and UDP.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The private ingress these listeners were bound inside, if any.
    #[must_use]
    pub fn ingress(&self) -> Option<&crate::netns::PreparedIngress> {
        self.ingress.as_ref()
    }

    /// The four socket file descriptors required by `listen_socket_map`.
    ///
    /// # Errors
    ///
    /// Refuses datapath attachment when either UDP socket is absent (ADR-0013).
    pub fn listeners(&self) -> Result<daer_ebpf::Listeners, String> {
        extract_listeners(&self.listener, self.datagrams.as_ref())
    }
}

fn extract_listeners(
    listener: &TransparentListener,
    datagrams: Option<&Arc<dyn DatagramIngress>>,
) -> Result<daer_ebpf::Listeners, String> {
    let Some(datagrams) = datagrams else {
        return Err(
            "the UDP relay is not bound, so the datapath has no datagram listener to \
             assign a redirected datagram to; refusing to attach rather than dropping \
             every UDP flow (see the WARN about the datagram socket)"
                .to_owned(),
        );
    };
    let Some(udp4) = datagrams.raw_fd() else {
        return Err(
            "the datagram ingress cannot expose an IPv4 socket fd, so the datapath \
             cannot assign redirected IPv4 datagrams to it"
                .to_owned(),
        );
    };
    let Some(udp6) = datagrams.raw_fd_v6() else {
        return Err(
            "the datagram ingress cannot expose an IPv6 socket fd, so the datapath \
             cannot assign redirected IPv6 datagrams to it"
                .to_owned(),
        );
    };
    Ok(daer_ebpf::Listeners {
        tcp4: listener.raw_fd_v4(),
        udp4,
        tcp6: listener.raw_fd_v6(),
        udp6,
    })
}

impl Daemon {
    /// Binds the transparent port and compiles the first generation.
    ///
    /// # Errors
    ///
    /// Returns the listener error when the port cannot be bound (it needs
    /// `IP_TRANSPARENT`, so this is where a missing capability shows up first), and a
    /// [`ReloadError`] when the configuration does not compile.
    pub fn bind(config: &Config, options: &RouterOptions) -> Result<Self, BindError> {
        Self::bind_in(config, options, None)
    }

    /// Binds the transparent port inside `ingress`, if one is supplied, and builds `gen1`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::bind`].
    pub fn bind_in(
        config: &Config,
        options: &RouterOptions,
        ingress: Option<crate::netns::PreparedIngress>,
    ) -> Result<Self, BindError> {
        let bound = BoundListeners::bind(ingress, options.so_mark)?;
        let flows = options
            .flow_registry
            .clone()
            .unwrap_or_else(|| Arc::new(ActiveFlowRegistry::new()));
        let options = options.clone().with_flow_registry(Some(Arc::clone(&flows)));
        let generations = Generations::new(config, &options).map_err(BindError::Config)?;
        Ok(Self::from_bound_generations(bound, generations, flows))
    }

    /// Builds `gen1` from pre-compiled routing rules and attaches it to already-bound
    /// transparent listeners.
    ///
    /// # Errors
    ///
    /// Returns [`BindError::Config`] when building `gen1` fails.
    pub fn from_bound_compiled(
        bound: BoundListeners,
        config: &Config,
        compiled: CompiledRouting,
        options: &RouterOptions,
    ) -> Result<Self, BindError> {
        let flows = options
            .flow_registry
            .clone()
            .unwrap_or_else(|| Arc::new(ActiveFlowRegistry::new()));
        let options = options.clone().with_flow_registry(Some(Arc::clone(&flows)));
        let generations = Generations::new_from_compiled(config, compiled, &options)
            .map_err(BindError::Config)?;
        Ok(Self::from_bound_generations(bound, generations, flows))
    }

    fn from_bound_generations(
        bound: BoundListeners,
        generations: Generations,
        flows: Arc<ActiveFlowRegistry>,
    ) -> Self {
        Self {
            listener: bound.listener,
            port: bound.port,
            generations: Arc::new(generations),
            ids: bound.ids,
            supervisor: Supervisor::new(),
            flows,
            datapath: DatapathStatus::default(),
            datagrams: bound.datagrams,
            datagram_stats: bound.datagram_stats,
            ingress: bound.ingress,
        }
    }

    /// Shared live-flow registry owned by this daemon.
    #[must_use]
    pub fn flow_registry(&self) -> Arc<ActiveFlowRegistry> {
        Arc::clone(&self.flows)
    }

    /// Cleanly closes active TCP flows and UDP sessions matching the selector.
    pub async fn close_flows(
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

    /// The current generation, pinned into an `Arc`.
    ///
    /// Returns the generation rather than its router because the borrow has to outlive the
    /// call: a flow is pinned to the rules it arrived under, and an `Arc` is what keeps
    /// those rules alive while the flow runs.
    #[must_use]
    pub fn generation(&self) -> Arc<crate::generation::Generation> {
        self.generations.current()
    }

    /// The generation store, for a control-plane client that must read the current one
    /// per request (the admin socket).
    #[must_use]
    pub fn generations(&self) -> Arc<crate::generation::Generations> {
        Arc::clone(&self.generations)
    }

    /// How often to probe nodes, from the configuration the daemon was built with.
    ///
    /// Read from the *current* generation so a reload can change it: the scheduler is restarted
    /// on reload, and a value captured at startup would silently ignore the new file.
    #[must_use]
    pub fn health_interval(&self) -> daer_config::TimeSpan {
        self.generations.current().health_interval()
    }

    /// The datagram relay's counters, if the relay is running.
    #[must_use]
    pub fn datagram_stats(&self) -> Option<Arc<DatagramCounters>> {
        self.datagram_stats.as_ref().map(Arc::clone)
    }

    /// The private ingress this daemon's listeners were bound in, if any.
    ///
    /// The attach step reads the peer MAC, ifindex and namespace from this value. It is the
    /// same value the bind used, so a caller cannot accidentally attach a different pair.
    #[must_use]
    pub fn ingress(&self) -> Option<&crate::netns::PreparedIngress> {
        self.ingress.as_ref()
    }

    /// The four fds the datapath may assign a redirected flow to.
    ///
    /// # Errors
    ///
    /// Returns a message naming the missing half when a UDP relay could not bind. The
    /// datapath must not be attached in that state: a redirected datagram with no listener
    /// in its `listen_socket_map` slot is shot after the datapath has already taken it off
    /// the direct path, which looks exactly like a network outage.
    pub fn listeners(&self) -> Result<daer_ebpf::Listeners, String> {
        extract_listeners(&self.listener, self.datagrams.as_ref())
    }

    /// Runs the accept loop until `shutdown` resolves.
    ///
    /// Reload is *not* driven from here: it needs a file watch and a signal, and both are
    /// the caller's policy rather than the data path's.
    ///
    /// # Errors
    ///
    /// Returns an accept failure that is not resource exhaustion. Per-flow failures are
    /// counted in [`Self::stats`], not returned.
    pub async fn serve(
        &self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), RelayError> {
        // The generation is re-read per flow, so a reload is visible to the next flow
        // without restarting the loop.
        let supervisor = self.supervisor.clone();
        let loop_router = Arc::new(RouterForGeneration {
            generations: Arc::clone(&self.generations),
        });
        let Some(ingress) = self.datagrams.as_ref() else {
            // No datagram socket: TCP only, which is what `Daemon::bind` reported at `WARN`.
            serve_parallel(&self.listener, loop_router, &supervisor, shutdown).await?;
            return Ok(());
        };

        let service = DatagramService {
            ingress: Arc::clone(ingress),
            router: Arc::new(DatagramRouterForGeneration {
                generations: Arc::clone(&self.generations),
            }),
            options: RelayOptions::default(),
            stats: self
                .datagram_stats
                .as_ref()
                .map_or_else(|| Arc::new(DatagramCounters::default()), Arc::clone),
        };
        let udp = daer_relay::relay::serve_datagrams(
            service.ingress,
            service.router,
            service.options,
            service.stats,
            std::future::pending(),
        );
        let tcp = serve_parallel(&self.listener, loop_router, &supervisor, shutdown);
        supervise(tcp, udp).await?;
        let stats = self.stats();
        daer_observe::info!(
            daer_observe::EventCode::FlowAcceptStopped,
            accepted = stats.accepted,
            rejected = stats.rejected,
            failed = stats.failed,
            "relay accept loop stopped"
        );
        Ok(())
    }

    /// A point-in-time snapshot of the loop's counters.
    #[must_use]
    pub fn stats(&self) -> ServeStats {
        self.supervisor.metrics().snapshot()
    }

    /// Rebuilds the configuration and publishes it atomically.
    ///
    /// A generation that fails to build publishes nothing, so a bad reload leaves the
    /// running policy untouched — see [`Generations::reload`].
    ///
    /// # Errors
    ///
    /// Returns [`ReloadError`], which names the generation that is still serving.
    pub fn reload(&self, config: &Config, options: &RouterOptions) -> Result<(), ReloadError> {
        self.reload_report(config, options).map(|_| ())
    }

    /// Rebuilds the configuration, publishes it atomically, and returns the structured
    /// [`ReloadReport`].
    ///
    /// Always threads this daemon's shared [`ActiveFlowRegistry`] into the new generation so
    /// flows survive reloads cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`ReloadError`], which names the generation that is still serving.
    pub fn reload_report(
        &self,
        config: &Config,
        options: &RouterOptions,
    ) -> Result<ReloadReport, ReloadError> {
        let options = options
            .clone()
            .with_flow_registry(Some(Arc::clone(&self.flows)));
        self.generations.reload(config, &options)
    }
}

/// Why a daemon could not be created.
#[derive(Debug)]
pub enum BindError {
    /// The transparent port could not be bound.
    Ingress(RelayError),
    /// The configuration does not compile.
    Config(ReloadError),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ingress(error) => write!(f, "cannot bind the transparent port: {error}"),
            Self::Config(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for BindError {}

/// A [`Decide`](Decide) that reads the *current* generation per flow.
///
/// Without this the loop would hold the router of the generation it started with, and a
/// reload would change nothing until the loop restarted — which is exactly the connection
/// drop a reload is supposed to avoid.
struct RouterForGeneration {
    generations: Arc<Generations>,
}

impl Decide for RouterForGeneration {
    type Upstream = <Router as Decide>::Upstream;
    type Future<'a>
        = <Router as Decide>::Future<'a>
    where
        Self: 'a;

    fn decide<'a>(&'a self, flow: &'a daer_relay::Accepted) -> Self::Future<'a> {
        // `current()` is an atomic read of an `Arc`, so this is cheap on the hot path. The
        // `Arc` is moved into the future: it is what pins this flow to the rules it arrived
        // under, even if a reload swaps the generation while the flow is being opened.
        let generation = self.generations.current();
        Box::pin(async move {
            let router = generation.router();
            Decide::decide(router, flow).await
        })
    }
}

/// A [`DatagramRouter`](daer_relay::DatagramRouter) that reads the *current* generation
/// per session.
///
/// The datagram half had no equivalent of [`RouterForGeneration`]: it captured one
/// `Arc<Router>` when the relay started, so a `SIGHUP` reload changed nothing for UDP. New
/// datagram flows kept being routed by the rules the process booted with, silently and
/// indefinitely, while TCP followed the new file.
struct DatagramRouterForGeneration {
    generations: Arc<Generations>,
}

impl std::fmt::Debug for DatagramRouterForGeneration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DatagramRouterForGeneration(..)")
    }
}

impl daer_relay::DatagramRouter for DatagramRouterForGeneration {
    fn refusal_epoch(&self) -> (u64, u64) {
        self.generations.current().router().refusal_epoch()
    }

    fn open_datagram<'a>(
        &'a self,
        facts: FlowFacts,
        initial_payload: &'a [u8],
    ) -> daer_relay::OpenDatagram<'a> {
        // The generation is pinned into an `Arc` *before* the future is created: it is what
        // keeps this session's rules alive, and what stops a reload landing between the
        // verdict and the dial from changing where the flow goes.
        let generation = self.generations.current();
        Box::pin(async move {
            generation
                .router()
                .open_datagram_with_payload(facts, initial_payload)
                .await
        })
    }
}

/// Resolves `wan-interface = "auto"` to the interface carrying the default route.
///
/// # Errors
///
/// Returns a message when no default route exists, which is not a configuration error but
/// an environment one: a box with no route cannot proxy anything.
pub fn detect_wan_interface() -> Result<String, String> {
    // `/proc/net/route` is the dependency-free way to read the main table: the default
    // route is the one with destination 00000000 and the lowest metric.
    let table = std::fs::read_to_string("/proc/net/route")
        .map_err(|error| format!("cannot read /proc/net/route: {error}"))?;
    let mut best: Option<(u32, String)> = None;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let (name, destination, flags, metric) = (fields[0], fields[1], fields[3], fields[6]);
        if destination != "00000000" {
            continue;
        }
        // RTF_UP is 0x0001: a route that is not up is not a default.
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            continue;
        };
        if flags & 0x0001 == 0 {
            continue;
        }
        let metric = metric.parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(current, _)| metric < *current) {
            best = Some((metric, name.to_owned()));
        }
    }
    best.map(|(_, name)| name)
        .ok_or_else(|| "no default route: cannot detect the WAN interface".to_owned())
}

/// Expands `wan-interface = "auto"` or passes an explicit interface list through.
///
/// # Errors
///
/// As [`detect_wan_interface`], when `auto` is asked for and no default route exists.
pub fn resolve_interfaces(
    lan: &[String],
    wan: &WanInterface,
) -> Result<(Vec<String>, Vec<String>), String> {
    let resolved_wan = match wan {
        WanInterface::Auto => {
            let detected = detect_wan_interface()?;
            daer_observe::info!(daer_observe::EventCode::DaemonWanDetected,interface = %detected, "detected the WAN interface");
            vec![detected]
        }
        WanInterface::Named(names) => {
            // Validation rejects duplicates, but this function is also reachable from tests
            // and library callers; collapsing here keeps a duplicate out of the datapath.
            let mut unique = Vec::with_capacity(names.len());
            for name in names {
                if !unique.contains(name) {
                    unique.push(name.clone());
                }
            }
            unique
        }
    };
    Ok((lan.to_vec(), resolved_wan))
}

/// The listener's local address, for logging and for the kernel parameter.
#[must_use]
pub fn listen_address(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_resolves_to_one_interface() {
        // Only asserts the shape, not the name: the test box's default route is not the
        // developer's. A box with no route is skipped rather than failed.
        let (lan, wan) = match resolve_interfaces(&[], &WanInterface::Auto) {
            Ok(resolved) => resolved,
            Err(reason) => {
                eprintln!("skipped: {reason}");
                return;
            }
        };
        assert!(lan.is_empty());
        assert_eq!(wan.len(), 1, "auto must resolve to exactly one name");
        assert_ne!(wan[0], "auto", "the literal must not survive resolution");
    }

    #[test]
    fn a_named_interface_is_passed_through() {
        let (_, wan) = resolve_interfaces(&[], &WanInterface::Named(vec!["eth0".to_owned()]))
            .expect("resolves");
        assert_eq!(wan, ["eth0"]);
    }

    #[test]
    fn an_explicit_interface_list_is_passed_through_in_order() {
        let (_, wan) = resolve_interfaces(
            &[],
            &WanInterface::Named(vec!["eth0".to_owned(), "wg0".to_owned()]),
        )
        .expect("resolves");
        assert_eq!(wan, ["eth0", "wg0"]);
    }
}
