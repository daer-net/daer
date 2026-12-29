// SPDX-License-Identifier: AGPL-3.0-only

//! Attaching the kernel datapath: the step that makes `daer` a proxy rather than a library.
//!
//! # What has to be true before this runs
//!
//! * the private ingress namespace exists, `daer0peer` has moved into it, and the host end
//!   `daer0` is up; see [`crate::netns::PreparedIngress`];
//! * the transparent listeners are bound **inside that namespace**, because their fds go into
//!   `PARAM` and `listen_socket_map`;
//! * the process holds `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON` (the verifier's
//!   `allow_ptr_leaks` gate) and `CAP_SYS_ADMIN` (the namespace).
//!
//! # Why the pair crosses a namespace
//!
//! The datapath redirects a matching flow onto `daer0`; its peer `daer0peer` is where the
//! packet must be assigned to the listener. A host-generated packet and a listener in the
//! same namespace can produce a successful `bpf_sk_assign` and still fail local delivery
//! with `NO_SOCKET`. The namespace boundary is therefore part of the datapath, not a
//! deployment preference (ADR-0038).
//!
//! # Why the policy routing is namespace-local
//!
//! `daer0peer` delivers a redirected packet with a **non-local** destination address. The
//! private ingress namespace only hands such a packet to the `bpf_sk_assign`-ed socket when
//! a rule sends it to a `local` route:
//!
//! ```text
//! ip rule  add iif daer0peer table 2023
//! ip route add local default dev lo table 2023
//! ```
//!
//! and the same pair for IPv6. The rule is keyed by the ingress interface, not by
//! `fwmark`: listener replies also carry the datapath's mark so the host recognises them as
//! daer's own egress, and a mark-keyed rule in this namespace would route those replies back
//! to `lo`. [`crate::netns::PreparedIngress`] installs the policy routing and per-device
//! sysctls together with the namespace and veth pair; when the namespace is torn down on
//! shutdown, the kernel reclaims all of it atomically (ADR-0038, ADR-0066).
//!
//! # Why the link layer type decides the program
//!
//! The datapath has two variants of every hook: an `_l2` one that starts parsing after the
//! Ethernet header, and an `_l3` one that starts at the IP header. Attaching both to one
//! interface is not "belt and braces": the wrong variant reads the first bytes of the IP
//! header as a MAC address (or vice versa) and misclassifies every packet. [`LinkKind`] is
//! read from the kernel with `SIOCGIFHWADDR`, which — unlike `/sys/class/net/<if>/type` —
//! answers for the *calling* network namespace and picks exactly one variant.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use daer_ebpf::loader;

/// The device the datapath redirects through.
pub const DEVICE: &str = "daer0";
/// Its peer, which the transparent listener is reachable through.
pub const PEER: &str = "daer0peer";

/// How long a start waits for a previous run's veth pair to be released.
///
/// Deleting the private ingress namespace unmounts it synchronously, but the kernel unregisters
/// the veth peer and its host end asynchronously. A `systemctl restart` can therefore start the
/// next daemon while the previous run's `daer0` is still visible in the host namespace. The pair
/// cannot be deleted here: it may belong to another daemon. Waiting for it to disappear is the
/// only action that is safe in both cases.
const PAIR_RELEASE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often [`create_device_pair`] checks whether the previous pair has been released.
const PAIR_RELEASE_POLL: Duration = Duration::from_millis(20);

/// True when `ip link add` failed because the interface name is already taken.
///
/// `ip` prints the kernel's `strerror`, so the English text is not a stable API. It is only a
/// hint for the one race that `interface_exists` cannot observe: the old pair can disappear
/// between the failed add and the check, and treating that as a permanent error would turn a
/// successful restart into a start-limit failure.
fn is_name_conflict(error: &DatapathError) -> bool {
    matches!(
        error,
        DatapathError::Command { message, .. } if message.contains("File exists")
    )
}

/// `ARPHRD_ETHER` from `<linux/if_arp.h>`.
const ARPHRD_ETHER: u16 = 1;

/// The ARPHRD type of an interface, which decides how many link-layer bytes precede the
/// IP header.
///
/// Only two answers matter to the datapath: a device that carries an Ethernet header
/// (`_l2`), and one that does not (`_l3` — TUN, WireGuard, PPP, and the `netkit`/`veth`
/// ends whose traffic is already L3). Anything else is refused rather than guessed: a
/// wrong guess misparses every packet on that interface, which is silent and total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// `ARPHRD_ETHER` (1): a 14-byte Ethernet header precedes the IP header.
    Ethernet,
    /// `ARPHRD_NONE` (0xFFFE), `ARPHRD_TUNNEL`, `ARPHRD_PPP`, ...: the packet starts at IP.
    RawIp,
}

impl LinkKind {
    /// Reads the link kind of `interface` from the kernel, in the calling network namespace.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError::Device`] when the interface does not exist or reports a
    /// hardware type the datapath has no parser for.
    pub fn of(interface: &str) -> Result<Self, DatapathError> {
        let arphrd = arphrd_type(interface)?;
        Self::from_arphrd(interface, arphrd)
    }

    /// Maps an `ARPHRD_*` value, naming the interface when it is unsupported.
    ///
    /// Split from [`Self::of`] so the mapping is testable without a real device of every
    /// kind.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError::Device`] for a hardware type with no `_l2`/`_l3` variant.
    pub fn from_arphrd(interface: &str, arphrd: u32) -> Result<Self, DatapathError> {
        match arphrd {
            // ARPHRD_ETHER
            1 => Ok(Self::Ethernet),
            // ARPHRD_NONE (0xFFFE), ARPHRD_PPP (512), ARPHRD_TUNNEL (768),
            // ARPHRD_TUNNEL6 (769), ARPHRD_SIT (776), ARPHRD_IPGRE (778),
            // ARPHRD_RAWIP (519), ARPHRD_WIREGUARD (65534 == 0xFFFE is NONE).
            512 | 519 | 768 | 769 | 776 | 778 | 65_534 => Ok(Self::RawIp),
            other => Err(DatapathError::Device(format!(
                "{interface} has ARPHRD type {other}, which has no datapath parser; \
                 exclude it with `lan`/`wan` or use an Ethernet or L3 interface"
            ))),
        }
    }

    /// The `_l2` program when this is an Ethernet device, `_l3` otherwise.
    const fn pick(self, l2: &'static str, l3: &'static str) -> &'static str {
        match self {
            Self::Ethernet => l2,
            Self::RawIp => l3,
        }
    }
}

/// The `ARPHRD_*` hardware type of `interface`, resolved in the calling network namespace.
///
/// # Why not `/sys/class/net/<if>/type`
///
/// `/sys/class/net` is the *initial* network namespace's view on the kernels daer runs on: a
/// thread that entered a private netns with `setns(2)` still lists the host's devices there.
/// `daer run` enters its private ingress namespace while it is preparing the datapath, and a
/// veth created inside that namespace (`dw*` in the DHCP fixture) then has no sysfs entry at
/// all — the read fails with `ENOENT` and the daemon refuses to attach. `SIOCGIFHWADDR` goes
/// through the socket's own namespace, so it answers for the device the following `ip` and
/// `tc` commands will act on.
///
/// The request is issued on an `AF_INET` datagram socket because that is the family
/// `SIOCGIFHWADDR` is defined for; an unprivileged process may open it and the ioctl is a
/// read.
///
/// # Errors
///
/// Returns [`DatapathError::Device`] when the name cannot be expressed as an interface name,
/// the socket cannot be opened, or the kernel reports no such device. The errno text is kept
/// so an operator sees `No such device` rather than a bare failure.
fn hwaddr(interface: &str) -> Result<(u16, [u8; 6]), DatapathError> {
    /// `struct ifreq` from `<net/if.h>`, sized by hand.
    ///
    /// `libc` does not expose `ifreq` for Linux (`ifr_ifru` is a union it leaves out).
    /// `data` is the union's storage: `ifr_hwaddr.sa_family` sits at bytes `0..2` and the
    /// hardware address bytes sit at `2..8`.
    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        data: [u8; IFREQ_DATA_LEN],
    }

    const SIOCGIFHWADDR: libc::c_ulong = 0x8927;
    /// `sizeof(((struct ifreq *)0)->ifr_ifru)`, which is `sizeof(struct sockaddr)`.
    const IFREQ_DATA_LEN: usize = 24;

    if interface.is_empty() || interface.len() >= libc::IFNAMSIZ {
        return Err(DatapathError::Device(format!(
            "{interface:?} is not a valid interface name (1..{} bytes)",
            libc::IFNAMSIZ - 1
        )));
    }

    let mut request = IfReq {
        name: [0; libc::IFNAMSIZ],
        data: [0; IFREQ_DATA_LEN],
    };
    for (slot, byte) in request.name.iter_mut().zip(interface.bytes()) {
        // `interface` is a byte string, not necessarily UTF-8, and the kernel reads this field
        // as a C string. `c_char` is `i8` on x86 and `u8` on ARM, so the cast goes through the
        // same width rather than assuming a sign.
        *slot = byte as libc::c_char;
    }

    // SAFETY: `socket(2)` takes plain integers and returns a file descriptor. `SOCK_CLOEXEC`
    // keeps the descriptor out of the daemon's children (the `tc`/`ip` commands).
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(DatapathError::Device(format!(
            "cannot open a socket to read the link type of {interface}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `request` is a live, correctly sized `ifreq` for the duration of the call and
    // `SIOCGIFHWADDR` writes only into it; `fd` is the socket opened above.
    let result = unsafe { libc::ioctl(fd, SIOCGIFHWADDR, &raw mut request) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `fd` is owned by this function and was not closed elsewhere.
    unsafe { libc::close(fd) };

    if result < 0 {
        return Err(DatapathError::Device(format!(
            "cannot read the link type of {interface}: {error}"
        )));
    }
    // `sa_family` is the hardware type for this request, in the host's byte order; the field
    // is 16 bits wide and the kernel never writes beyond it here.
    let family = u16::from_ne_bytes([request.data[0], request.data[1]]);
    let mac = [
        request.data[2],
        request.data[3],
        request.data[4],
        request.data[5],
        request.data[6],
        request.data[7],
    ];
    Ok((family, mac))
}

fn arphrd_type(interface: &str) -> Result<u32, DatapathError> {
    Ok(u32::from(hwaddr(interface)?.0))
}

/// What went wrong while wiring the datapath.
#[derive(Debug)]
pub enum DatapathError {
    /// A required command is missing.
    Missing(String),
    /// A command ran and failed.
    Command {
        /// The command line, for the log.
        command: String,
        /// Its stderr.
        message: String,
    },
    /// The object could not be loaded or attached.
    Object(loader::LoadError),
    /// The device pair could not be prepared.
    Device(String),
}

impl std::fmt::Display for DatapathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(command) => write!(f, "`{command}` is not installed"),
            Self::Command { command, message } => {
                write!(f, "`{command}` failed: {}", message.trim())
            }
            Self::Object(error) => write!(f, "{error}"),
            Self::Device(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for DatapathError {}

/// Runs an `ip -batch -` script in `namespace` (or the host namespace when `None`).
pub(crate) fn run_ip_batch_in(
    namespace: Option<&str>,
    family: Option<&str>,
    force: bool,
    script: &str,
) -> Result<(), DatapathError> {
    use std::io::Write as _;
    use std::process::Stdio;

    let mut command = Command::new("ip");
    if let Some(namespace) = namespace {
        command.args(["-n", namespace]);
    }
    if let Some(family) = family {
        command.arg(family);
    }
    if force {
        command.arg("-force");
    }
    command.args(["-batch", "-"]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| DatapathError::Missing("ip".to_owned()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|_| DatapathError::Missing("ip".to_owned()))?;
    if !output.status.success() {
        return Err(DatapathError::Command {
            command: format!("ip -batch - ({})", script.trim().replace('\n', "; ")),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(())
}

fn run<S: AsRef<std::ffi::OsStr>>(line: &[S]) -> Result<String, DatapathError> {
    let Some((program, arguments)) = line.split_first() else {
        return Err(DatapathError::Missing(String::new()));
    };
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|_| DatapathError::Missing(program.as_ref().to_string_lossy().into_owned()))?;
    if !output.status.success() {
        let command = line
            .iter()
            .map(|part| part.as_ref().to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(DatapathError::Command {
            command,
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// True when `interface` exists in the current network namespace.
///
/// Resolved directly via `if_nametoindex(3)` (`SIOCGIFINDEX` in the calling netns), avoiding
/// both `/sys/class/net` namespace confusion and subprocess overhead.
#[must_use]
pub fn interface_exists(interface: &str) -> bool {
    ifindex(interface).is_ok()
}

/// Deletes `interface` if it currently exists in the host namespace.
///
/// Issues a direct 32-byte `RTM_DELLINK` netlink request by ifindex so shutdown performs
/// zero subprocess spawns (ADR-0066). Safe only when the caller holds the single-instance
/// [`crate::netns::DaemonLock`], which guarantees no other `daer` process owns the device.
pub(crate) fn delete_device_if_exists(interface: &str) {
    let Ok(idx) = ifindex(interface) else {
        return;
    };
    if delete_link_by_index(idx).is_err() {
        let _ = run(&["ip", "link", "del", "dev", interface]);
    }
}

/// Removes a network interface in the calling network namespace via `RTM_DELLINK`.
fn delete_link_by_index(index: u32) -> std::io::Result<()> {
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    #[repr(C)]
    struct DelLinkRequest {
        header: libc::nlmsghdr,
        info: libc::ifinfomsg,
    }

    // SAFETY: `socket(2)` takes integer constants and returns a fresh fd or -1.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is non-negative and exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: All-zero bit pattern is valid for plain C POD structs `nlmsghdr`/`ifinfomsg`/`sockaddr_nl`.
    let mut request: DelLinkRequest = unsafe { std::mem::zeroed() };
    request.header.nlmsg_len = std::mem::size_of::<DelLinkRequest>() as u32;
    request.header.nlmsg_type = libc::RTM_DELLINK;
    request.header.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    request.header.nlmsg_seq = 1;
    request.info.ifi_family = libc::AF_UNSPEC as u8;
    request.info.ifi_index = i32::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ifindex overflows i32"))?;

    // SAFETY: All-zero bit pattern is valid for plain C POD struct `sockaddr_nl`.
    let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    // SAFETY: `request` and `kernel_addr` are valid, aligned, and live for the duration of `sendto`.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            (&raw const request).cast(),
            std::mem::size_of::<DelLinkRequest>(),
            0,
            (&raw const kernel_addr).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ack = [0u8; 256];
    // SAFETY: `ack` is writable for `ack.len()` bytes.
    let received = unsafe { libc::recv(fd.as_raw_fd(), ack.as_mut_ptr().cast(), ack.len(), 0) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = received as usize;
    let hdr_len = std::mem::size_of::<libc::nlmsghdr>();
    if received < hdr_len + std::mem::size_of::<i32>() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short netlink ACK for RTM_DELLINK",
        ));
    }
    // SAFETY: `received >= sizeof(nlmsghdr) + sizeof(i32)`; reading unaligned fields avoids
    // alignment assumptions on the stack buffer.
    let nlmsg_type = u16::from_ne_bytes([ack[4], ack[5]]);
    if nlmsg_type != libc::NLMSG_ERROR as u16 {
        return Err(io::Error::other(format!(
            "unexpected netlink response type {nlmsg_type} for RTM_DELLINK"
        )));
    }
    let code = i32::from_ne_bytes([
        ack[hdr_len],
        ack[hdr_len + 1],
        ack[hdr_len + 2],
        ack[hdr_len + 3],
    ]);
    if code == 0 || code == -libc::ENODEV {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-code))
    }
}

/// Creates the veth pair with the peer already inside the private ingress namespace and
/// brings the host end up in a single batched `ip` invocation.
///
/// The namespace is created first, and the peer is placed in it in the same netlink
/// operation that creates the host end. That atomicity is the ownership boundary: there is
/// no interval in which both ends live in the host namespace, so a `SIGKILL` at any point
/// after this call leaves both ends owned by the namespace and the kernel removes the pair
/// when the namespace dies.
///
/// Because [`crate::netns::DaemonLock`] guarantees this process is the sole `daer` instance,
/// any pre-existing `daer0` in the host namespace belongs to a dead run (for example, a
/// `SIGKILL`ed daemon or an async kernel `cleanup_net` waiting on orphan sockets) and is
/// deleted immediately before retrying.
///
/// # Errors
///
/// Returns [`DatapathError`] naming the command that failed. `ip` is required; there is no
/// netlink fallback because a partial implementation of "create a veth pair" is a much
/// larger surface than one `ip` invocation.
pub fn create_device_pair(namespace: &str) -> Result<(), DatapathError> {
    let script = format!(
        "link add {DEVICE} type veth peer name {PEER} netns {namespace}\n\
         link set {DEVICE} up\n"
    );
    let deadline = Instant::now() + PAIR_RELEASE_TIMEOUT;
    let mut cleaned_stale = false;
    loop {
        match run_ip_batch_in(None, None, false, &script) {
            Ok(()) => return Ok(()),
            Err(error) => {
                // Only an occupied name is retryable. A missing `ip`, a missing namespace or
                // a permission failure is the real answer and must not be hidden behind the
                // timeout.
                if !is_name_conflict(&error)
                    && !(interface_exists(DEVICE) || interface_exists(PEER))
                {
                    return Err(error);
                }
                if !cleaned_stale {
                    cleaned_stale = true;
                    delete_device_if_exists(DEVICE);
                    continue;
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(DatapathError::Device(format!(
                "{DEVICE}/{PEER} still exists in the host namespace after {}s; \
                 remove the stale link with `ip link del {DEVICE}` and start daer again",
                PAIR_RELEASE_TIMEOUT.as_secs()
            )));
        }
        std::thread::sleep(PAIR_RELEASE_POLL);
    }
}

/// Brings a host-visible link up.
///
/// # Errors
///
/// Returns [`DatapathError::Command`] naming the failing `ip` invocation.
pub fn link_up(interface: &str) -> Result<(), DatapathError> {
    run(&["ip", "link", "set", interface, "up"]).map(|_| ())
}

/// Adds the host end's IPv6 link-local next-hop address.
///
/// The ingress namespace's IPv6 default route points at this address, exactly as its IPv4
/// route points at [`crate::netns::HOST_IPV4`]. `nodad` is required: duplicate address
/// detection would leave the address tentative and the route unusable for the first
/// seconds of a run.
///
/// # Errors
///
/// Returns [`DatapathError::Command`] when the address cannot be added. IPv6 is optional at
/// the caller; IPv4 proxying must not depend on a kernel built without it.
pub fn add_ipv6_link_local(interface: &str) -> Result<(), DatapathError> {
    let address = format!("{}/128", crate::netns::HOST_IPV6);
    run(&[
        "ip", "-6", "addr", "add", &address, "dev", interface, "nodad",
    ])
    .map(|_| ())
}

/// The MAC address of a link in the current network namespace.
///
/// Read directly through `SIOCGIFHWADDR` so no subprocess is spawned and the lookup is
/// always scoped to the calling thread's network namespace.
///
/// # Errors
///
/// Returns [`DatapathError::Device`] when the link does not exist, cannot be queried, or
/// is not an Ethernet device.
pub fn link_mac(interface: &str) -> Result<[u8; 6], DatapathError> {
    let (family, mac) = hwaddr(interface)?;
    if family != ARPHRD_ETHER {
        return Err(DatapathError::Device(format!(
            "{interface} is not an Ethernet link (ARPHRD {family})"
        )));
    }
    Ok(mac)
}

/// The ifindex of a link in the current network namespace.
///
/// Resolved directly through `if_nametoindex(3)` in the calling thread's network namespace.
///
/// # Errors
///
/// Returns [`DatapathError::Device`] when the name is invalid or the link does not exist.
pub fn ifindex(interface: &str) -> Result<u32, DatapathError> {
    let Ok(name) = std::ffi::CString::new(interface) else {
        return Err(DatapathError::Device(format!(
            "{interface:?} is not a valid interface name"
        )));
    };
    // SAFETY: `name` is a valid NUL-terminated C string for the duration of the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(DatapathError::Device(format!(
            "interface {interface} does not exist in the current network namespace"
        )));
    }
    Ok(index)
}

/// Loads the object, attaches every program, and returns the handle.
///
/// The six cgroup v2 hooks are attached before the TC hooks: they populate the
/// `cookie_pid_map` that makes `pname(...)` a real predicate, not an accepted but inert
/// configuration key. Their links are fd-owned by the same `Ebpf` object as the TCX links,
/// so dropping the handle detaches both.
///
/// The handle must be kept alive for the lifetime of the daemon: dropping it detaches the
/// programs and removes the policy routing, and the box silently stops proxying.
///
/// # Errors
///
/// Returns [`DatapathError::Object`] for a load or attach failure; the message names the
/// program or map, because "eBPF failed" is not actionable.
pub fn attach(
    object: &std::path::Path,
    param: &daer_ebpf::RuntimeParam,
    lan: &[String],
    wan: &[String],
    listeners: Listeners,
    policy: &daer_routing::Policy,
    ingress: &crate::netns::PreparedIngress,
) -> Result<Attached, DatapathError> {
    use aya::programs::tc::TcAttachType;
    use daer_ebpf::loader::attach_tc;
    use daer_ebpf::names::program;

    loader::require_tcx().map_err(DatapathError::Object)?;
    let mut ebpf = loader::load_path(object, param).map_err(DatapathError::Object)?;

    // The map is the runtime source of truth for the redirect target. Leaving it at its
    // zero default makes `bpf_redirect(0, 0)` fail, and every control-plane flow is
    // dropped without a packet ever reaching the listener — the exact symptom of a
    // datapath that attaches cleanly but proxies nothing.
    daer_ebpf::set_device_ifindex(&mut ebpf, param.device_ifindex)
        .map_err(DatapathError::Object)?;

    // pname is a first-class routing predicate. The cgroup hooks are what populate
    // `cookie_pid_map`; attaching them here, before any flow can be served, is what
    // makes "accepted by the parser" and "actually matches" the same statement. A
    // host without cgroup v2 fails at startup rather than running with an inert
    // `pname(...)` rule.
    let cgroup_path = loader::cgroup_v2_path().map_err(DatapathError::Object)?;
    loader::attach_cgroup_hooks(&mut ebpf, &cgroup_path).map_err(DatapathError::Object)?;

    // Partition interfaces into disjoint LAN-only, WAN-only, and shared (router-on-a-stick)
    // roles before attaching. Attaching separate LAN and WAN TCX programs on the same
    // interface would both double-parse every packet and let LAN's `DAER_TC_PASS` short-circuit
    // WAN ingress; the combined hooks parse once and dispatch cleanly.
    let roles = partition_interface_roles(lan, wan);
    let mut resolved = Vec::with_capacity(roles.len());
    for (interface, role) in roles {
        let kind = LinkKind::of(&interface)?;
        resolved.push((interface, kind, role));
    }

    for (interface, kind, role) in &resolved {
        let (ingress_prog, egress_prog) = match role {
            InterfaceRole::Lan => (
                kind.pick(program::LAN_INGRESS_L2, program::LAN_INGRESS_L3),
                kind.pick(program::LAN_EGRESS_L2, program::LAN_EGRESS_L3),
            ),
            InterfaceRole::Wan => (
                kind.pick(program::WAN_INGRESS_L2, program::WAN_INGRESS_L3),
                kind.pick(program::WAN_EGRESS_L2, program::WAN_EGRESS_L3),
            ),
            InterfaceRole::Shared => (
                kind.pick(program::WAN_LAN_INGRESS_L2, program::WAN_LAN_INGRESS_L3),
                kind.pick(program::LAN_WAN_EGRESS_L2, program::LAN_WAN_EGRESS_L3),
            ),
        };
        attach_tc(&mut ebpf, ingress_prog, interface, TcAttachType::Ingress)
            .map_err(DatapathError::Object)?;
        attach_tc(&mut ebpf, egress_prog, interface, TcAttachType::Egress)
            .map_err(DatapathError::Object)?;
    }

    // The local device pair is split across two namespaces. `daer0` is the return path for
    // listener replies and stays in the host namespace; `daer0peer`, its ingress policy table
    // (`table 2023`), and per-device sysctls were already configured by `PreparedIngress::prepare`.
    attach_tc(
        &mut ebpf,
        program::DEVICE_INGRESS,
        DEVICE,
        TcAttachType::Ingress,
    )
    .map_err(DatapathError::Object)?;

    republish_policy(&mut ebpf, param.datapath_generation, policy)?;
    // Without this the datapath decides "proxy" and then has nowhere to send the packet:
    // `assign_listener` looks the socket up in `listen_socket_map` and returns -1 when it is
    // empty, so the flow dies with no diagnostic on either side.
    daer_ebpf::publish_listeners(&mut ebpf, listeners)
        .map_err(|error| DatapathError::Device(format!("cannot publish the listeners: {error}")))?;

    // The peer hook is attached last on purpose. A failure after this point must not leave
    // the object's host hooks alive without the peer hook; dropping `ebpf` closes every
    // fd-owned TCX link directly in the kernel, and dropping the namespace removes the pair.
    let _peer_link = ingress
        .namespace
        .with(|| {
            attach_tc(
                &mut ebpf,
                program::PEER_INGRESS,
                PEER,
                TcAttachType::Ingress,
            )
        })
        .map_err(|error| {
            DatapathError::Device(format!(
                "cannot enter {}: {error}",
                ingress.namespace.name()
            ))
        })?
        .map_err(DatapathError::Object)?;

    Ok(Attached {
        ebpf: std::sync::Arc::new(crate::decide::HandoffObserver::new(ebpf)),
        _namespace: Arc::clone(&ingress.namespace),
    })
}

/// Everything an attached datapath holds open.
///
/// All TCX and cgroup links are fd-owned `bpf_link`s inside `ebpf` (ADR-0042): dropping
/// `Attached` closes every link fd directly in the kernel without spawning a `setns` thread
/// or subprocess. `_namespace` is declared after `ebpf` so the links detach before the
/// private ingress namespace can drop (ADR-0066).
#[derive(Debug)]
pub struct Attached {
    /// The loaded object and the flow-fact observer over it.
    ///
    /// One field rather than two because they are the same resource: the observer reads
    /// `routing_handoff_map` out of this object, and republishing the policy on reload writes
    /// into it.
    ebpf: Arc<crate::decide::HandoffObserver>,
    /// Keeps the private ingress namespace alive past `ebpf`.
    _namespace: Arc<crate::netns::IngressNamespace>,
}

impl Attached {
    /// The observer the router should be built with.
    ///
    /// Returned as a trait object so `RouterOptions` does not have to name the eBPF type: the
    /// router only ever needs [`crate::decide::KernelObserver`].
    pub fn observer(&self) -> Arc<dyn crate::decide::KernelObserver> {
        Arc::clone(&self.ebpf) as Arc<dyn crate::decide::KernelObserver>
    }

    /// Runs `f` with the loaded object, for republishing a policy on reload.
    ///
    /// # Errors
    ///
    /// Returns a message when the object is no longer owned, which would be a shutdown race.
    pub fn with_ebpf<T>(&self, f: impl FnOnce(&mut aya::Ebpf) -> T) -> Result<T, String> {
        self.ebpf.with_ebpf(f)
    }

    /// Binds the private packet evidence to host-side error delivery before serving.
    ///
    /// # Errors
    /// An explicit request requires the map, UDP sockets, SO_RCVMARK and CAP_NET_RAW.
    pub fn enable_udp_feedback(
        &self,
        daemon: &crate::daemon::Daemon,
        mark: u32,
    ) -> anyhow::Result<()> {
        use anyhow::Context;
        use daer_relay::inbound::udp::feedback::Responder;
        let quotes = self
            .with_ebpf(daer_ebpf::handoff::UdpQuotes::take)
            .map_err(anyhow::Error::msg)??;
        let responder = Responder::new(mark, move |token| quotes.lookup(token))
            .context("cannot create UDP rejection sockets (requires CAP_NET_RAW)")?;
        daemon
            .datagrams
            .as_ref()
            .context("missing UDP listener")?
            .enable_feedback(responder)
            .context("cannot enable SO_RCVMARK for UDP rejection")
    }

    /// Takes the telemetry maps out of the object.
    ///
    /// The caller owns the reader for the rest of the run. Taking the maps is deliberate:
    /// one reader, no aliasing of a ring-buffer fd, and no hidden second consumer.
    ///
    /// # Errors
    ///
    /// Returns a message when the object is gone or a map has the wrong type.
    pub fn take_telemetry(&mut self) -> Result<daer_ebpf::telemetry::DatapathTelemetry, String> {
        self.ebpf
            .with_ebpf(daer_ebpf::telemetry::DatapathTelemetry::attach)
            .map_err(|error| format!("cannot access the datapath object: {error}"))?
            .map_err(|error| format!("cannot take the datapath telemetry maps: {error}"))
    }
}

/// Host-global settings the datapath needs but does not own.
///
/// These used to be written and restored by the daemon. A global forwarding policy is not
/// daer state: a `SIGKILL` left the daemon's value behind until the next start, and the next
/// start could mistake it for the operator's baseline. The operator sets them once; startup
/// refuses to change a single packet's path when they are missing.
const HOST_SYSCTL_PREREQUISITES: &[(&str, &str)] = &[
    ("net/ipv4/ip_forward", "1"),
    ("net/ipv4/conf/all/forwarding", "1"),
    ("net/ipv4/conf/all/rp_filter", "0"),
    ("net/ipv4/conf/all/arp_filter", "0"),
];

/// Checks the host-global settings the datapath needs but does not own.
///
/// IPv6 is optional: a kernel built without it has no
/// `/proc/sys/net/ipv6/conf/all/forwarding`; a dual-stack kernel must have forwarding on.
///
/// # Errors
///
/// Returns [`DatapathError::Device`] naming the first missing setting and how to set it.
pub fn check_host_sysctls() -> Result<(), DatapathError> {
    for (path, expected) in HOST_SYSCTL_PREREQUISITES {
        check_sysctl(path, expected)?;
    }
    if Path::new("/proc/sys/net/ipv6/conf/all/forwarding").exists() {
        check_sysctl("net/ipv6/conf/all/forwarding", "1")?;
    }
    Ok(())
}

fn check_sysctl(path: &str, expected: &str) -> Result<(), DatapathError> {
    let full = format!("/proc/sys/{path}");
    let current = std::fs::read_to_string(&full)
        .map_err(|error| DatapathError::Device(format!("cannot read {full}: {error}")))?;
    let current = current.trim();
    if current != expected {
        return Err(DatapathError::Device(format!(
            "{full} is `{current}`, but daer requires `{expected}`; add the value to \
             /etc/sysctl.d/99-daer.conf and run `sysctl --system`"
        )));
    }
    Ok(())
}

/// Applies host-side per-device (`daer0`) sysctls.
///
/// Host-global forwarding and martian settings are prerequisites checked by
/// [`check_host_sysctls`]; none are modified here. Because every knob written below belongs
/// to `daer0` — destroyed on shutdown — no drop-time restoration is needed (ADR-0066).
pub(crate) fn apply_host_device_sysctls() -> Result<(), DatapathError> {
    const HOST_KNOBS: &[(&str, &str)] = &[
        ("net/ipv4/conf/daer0/rp_filter", "0"),
        ("net/ipv4/conf/daer0/accept_local", "1"),
        ("net/ipv4/conf/daer0/arp_filter", "0"),
        ("net/ipv4/conf/daer0/forwarding", "1"),
        ("net/ipv6/conf/daer0/disable_ipv6", "0"),
        ("net/ipv6/conf/daer0/forwarding", "1"),
    ];

    for (path, value) in HOST_KNOBS {
        let full = format!("/proc/sys/{path}");
        if let Err(error) = std::fs::write(&full, value) {
            if path.starts_with("net/ipv6/") {
                daer_observe::warn!(
                    daer_observe::EventCode::DatapathIpv6Unavailable,
                    component = "sysctl",
                    %error,
                    "IPv6 sysctl is unavailable; continuing with IPv4"
                );
                continue;
            }
            return Err(DatapathError::Device(format!(
                "cannot write {full} = {value}: {error}"
            )));
        }
    }
    Ok(())
}

/// The listener file descriptors the datapath hands redirected flows to.
///
/// Re-exported from `daer-ebpf` rather than declared here: the keys are ABI, and a second
/// definition is a second thing that can drift.
pub use daer_ebpf::Listeners;

/// Publishes the epoch and rule count the datapath reads.
///
/// # What this writes
///
/// For a policy the encoder proved equivalent to userspace (ADR-0005), in this order:
///
/// 1. every entry's `struct match_set` into `routing_map[slot * MAX_MATCH_SET_LEN + index]`;
/// 2. every entry's prefixes into its own trie at `lpm_array_map[same key]`;
/// 3. the outbound ids the policy selects into `outbound_connectivity_map`, without which
///    `wan_outbound_is_alive` shoots every proxied SYN;
/// 4. `routing_meta_map[slot]` = the entry count, read back;
/// 5. `active_routing_epoch_map[0]` = the slot — the commit.
///
/// For a policy it could not prove equivalent, step 1 writes the **single** defer entry and
/// step 2 writes nothing: the kernel hands every flow to the control plane rather than deciding
/// it with a table that is missing rules. Both cases end with a non-empty table, which is the
/// property that matters — an attached datapath with `active_rules_len = 0` returns `-EPERM`
/// from `route()`, and every caller turns that into `DAER_TC_DROP`.
/// Publishes the epoch and rule count the datapath reads.
pub fn republish_policy(
    ebpf: &mut aya::Ebpf,
    generation: u16,
    policy: &daer_routing::Policy,
) -> Result<(), DatapathError> {
    use daer_ebpf::epoch::{Entry, Published, publish};
    use daer_ebpf::names::map;
    use daer_ebpf::publish::{AyaWriter, publish_lpm, publish_outbound_connectivity};

    // The active slot is read through a scope of its own: `AyaWriter` holds `&mut Ebpf` for as
    // long as it lives, so the trie and connectivity writes below could not otherwise happen.
    let active = {
        let writer = AyaWriter::new(ebpf);
        daer_ebpf::epoch::active_slot(&writer).unwrap_or(daer_ebpf::Slot::Zero)
    };
    let target = active.other();

    // Steps 1 and 2 run before the metadata, because the metadata is what makes them visible.
    let mut entries = Vec::with_capacity(policy.entries.len());
    for (index, entry) in policy.entries.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| {
            DatapathError::Device("the policy has more entries than a u32 can index".to_owned())
        })?;
        let key = daer_routing::Policy::key(target.index(), index);
        entries.push(Entry {
            map: map::ROUTING.to_owned(),
            key: key.to_be_bytes().to_vec(),
            value: entry.to_bytes().to_vec(),
        });
    }
    for (index, keys) in &policy.lpms {
        publish_lpm(ebpf, target, *index, keys).map_err(|error| {
            DatapathError::Device(format!(
                "cannot publish the trie for entry {index}: {error}"
            ))
        })?;
    }

    // Step 3: the ids this policy can select. A group id the datapath has no entry for is a
    // group whose every flow is dropped, so this is not optional.
    let ids: Vec<u8> = (daer_ebpf::abi::outbound::FIRST_GROUP
        ..=daer_ebpf::abi::outbound::LAST_GROUP)
        .filter(|id| policy.outbounds.name(*id).is_some())
        .collect();
    publish_outbound_connectivity(ebpf, &ids, true).map_err(|error| {
        DatapathError::Device(format!("cannot publish the outbound connectivity: {error}"))
    })?;

    let published: Published = {
        let writer = AyaWriter::new(ebpf);
        publish(&writer, u64::from(generation.max(1)), &entries, 0).map_err(|error| {
            DatapathError::Device(format!("cannot publish the routing epoch: {error}"))
        })?
    };

    if policy.equivalent {
        daer_observe::info!(
            daer_observe::EventCode::DatapathPolicyPublished,
            generation = generation,
            slot = target.index(),
            entries = published.entries,
            trie_entries = policy.lpms.len(),
            "datapath policy published: the kernel decides every flow itself"
        );
    } else {
        let reasons: Vec<String> = policy.reasons.iter().map(ToString::to_string).collect();
        if policy.is_partitioned() {
            daer_observe::info!(
                daer_observe::EventCode::DatapathPolicyPartitioned,
                generation = generation,
                slot = target.index(),
                entries = published.entries,
                reasons = ?reasons,
                "datapath policy published as a partition: the prefix rules execute in the \
                 kernel and the deferral gate hands the suffix to the control plane"
            );
        } else {
            daer_observe::warn!(
                daer_observe::EventCode::DatapathPolicyDeferred,
                generation = generation,
                slot = target.index(),
                entries = published.entries,
                reasons = ?reasons,
                "datapath policy published as a full deferral: every flow is handed to the \
                 control plane because the kernel cannot reproduce these rules faithfully"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterfaceRole {
    Lan,
    Wan,
    Shared,
}

/// Partitions configured LAN and WAN interfaces into disjoint per-device attach roles.
///
/// An interface listed in both `lan` and `wan` receives `InterfaceRole::Shared` so it gets
/// the combined single-parse TCX hooks instead of conflicting separate LAN/WAN programs.
fn partition_interface_roles(lan: &[String], wan: &[String]) -> Vec<(String, InterfaceRole)> {
    let mut roles: Vec<(String, InterfaceRole)> = Vec::with_capacity(lan.len() + wan.len());
    for iface in lan {
        if let Some((_, role)) = roles.iter_mut().find(|(name, _)| name == iface) {
            if *role == InterfaceRole::Wan {
                *role = InterfaceRole::Shared;
            }
        } else {
            roles.push((iface.clone(), InterfaceRole::Lan));
        }
    }
    for iface in wan {
        if let Some((_, role)) = roles.iter_mut().find(|(name, _)| name == iface) {
            if *role == InterfaceRole::Lan {
                *role = InterfaceRole::Shared;
            }
        } else {
            roles.push((iface.clone(), InterfaceRole::Wan));
        }
    }
    roles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_command_is_reported_by_name() {
        let error =
            run(&["definitely-not-a-real-command-daer", "--version"]).expect_err("must fail");
        assert!(
            matches!(error, DatapathError::Missing(_)),
            "expected Missing, got {error}"
        );
    }

    #[test]
    fn deleting_an_absent_device_is_a_no_op() {
        // Negative control: `delete_device_if_exists` short-circuits on `ifindex` without
        // spawning a subprocess or panicking when the interface does not exist.
        delete_device_if_exists("definitely-not-an-interface");
    }

    #[test]
    fn a_failing_command_carries_its_stderr() {
        // `false` exits 1 without output; the point is that the error is a `Command`, not a
        // panic and not a swallowed success.
        let error = run(&["false"]).expect_err("must fail");
        assert!(matches!(error, DatapathError::Command { .. }), "{error}");
    }

    #[test]
    fn an_absent_interface_is_not_reported_as_present() {
        assert!(!interface_exists("definitely-not-an-interface"));
    }

    #[test]
    fn the_loopback_interface_is_present() {
        // An environment without `lo` cannot run any of this, so the assertion doubles as a
        // sanity check on the interface lookup being usable in a sandbox.
        assert!(interface_exists("lo"));
        assert!(ifindex("lo").expect("lo has an ifindex") > 0);
        assert!(
            ifindex("definitely-not-an-interface").is_err(),
            "negative control: absent interface must fail ifindex"
        );
        assert!(
            link_mac("lo").is_err(),
            "negative control: loopback (ARPHRD_LOOPBACK) must not be accepted as Ethernet MAC"
        );
    }

    #[test]
    fn the_link_type_is_read_from_the_kernel_not_from_sysfs() {
        // The falsifier for INC-0002's DHCP failure: `daer run` reads the link kind while it
        // is preparing the datapath, and a device that exists only in the daemon's private
        // netns has no `/sys/class/net` entry. Reading the type through `SIOCGIFHWADDR`
        // resolves `lo` in the calling namespace and reports `ARPHRD_LOOPBACK` (772), which
        // sysfs would only agree with in the initial namespace.
        assert_eq!(
            arphrd_type("lo").expect("lo has a hardware type"),
            772,
            "ARPHRD_LOOPBACK"
        );
        // `lo` is a loopback device, so the datapath must refuse it rather than pick a
        // parser: a wrong pick here silently misparses every packet.
        let error = LinkKind::of("lo").expect_err("loopback has no parser");
        assert!(matches!(error, DatapathError::Device(_)), "{error}");
        assert!(error.to_string().contains("772"), "{error}");
    }

    #[test]
    fn an_absent_interface_has_no_link_type() {
        // The negative control: a name that resolves nowhere must fail, so a green result
        // above cannot be a function that returns a constant.
        let error = arphrd_type("definitely-not-an-interface").expect_err("must fail");
        assert!(matches!(error, DatapathError::Device(_)), "{error}");
    }

    #[test]
    fn an_overlong_interface_name_is_rejected_before_the_ioctl() {
        // `IFNAMSIZ`-1 bytes is the kernel's limit; a longer name would be truncated into a
        // *different*, possibly existing device.
        let error = arphrd_type(&"x".repeat(libc::IFNAMSIZ)).expect_err("must fail");
        assert!(matches!(error, DatapathError::Device(_)), "{error}");
    }

    #[test]
    fn shared_wan_lan_interfaces_receive_combined_role_while_disjoint_stay_separate() {
        let lan = vec!["br0".to_owned(), "eth0".to_owned()];
        let wan = vec!["eth0".to_owned(), "eth1".to_owned()];
        let roles = partition_interface_roles(&lan, &wan);
        assert_eq!(
            roles,
            vec![
                ("br0".to_owned(), InterfaceRole::Lan),
                ("eth0".to_owned(), InterfaceRole::Shared),
                ("eth1".to_owned(), InterfaceRole::Wan),
            ]
        );

        // Negative control: disjoint sets must never be upgraded to Shared.
        let disjoint = partition_interface_roles(&["br0".to_owned()], &["eth1".to_owned()]);
        assert_eq!(
            disjoint,
            vec![
                ("br0".to_owned(), InterfaceRole::Lan),
                ("eth1".to_owned(), InterfaceRole::Wan),
            ]
        );

        // Duplicate entries within a single role must be deduplicated without upgrading to Shared.
        let dup = partition_interface_roles(&["br0".to_owned(), "br0".to_owned()], &[]);
        assert_eq!(dup, vec![("br0".to_owned(), InterfaceRole::Lan)]);
    }
}
