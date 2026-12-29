// SPDX-License-Identifier: AGPL-3.0-only

//! The private network namespace that owns daer's ingress half.
//!
//! # Why a namespace, and why this one
//!
//! A host-generated packet still carries the originating socket's context when it is
//! redirected into a veth peer. `bpf_sk_assign` can return success on that packet while the
//! transport stack refuses to hand it to a listener in the *same* network namespace; the
//! drop is observable as `tcp_v4_rcv: NO_SOCKET`, even though the listener itself accepts a
//! direct connection. The reference implementation avoids this by putting its peer device,
//! its transparent listeners, and the local-delivery policy into a private namespace.
//!
//! `daer` does the same, explicitly:
//!
//! ```text
//!   host netns                              daer0ns
//!   ┌──────────────────────────┐            ┌──────────────────────────────┐
//!   │ wlan0 ── tc egress       │            │ daer0peer ── tc ingress      │
//!   │ daer0 (veth, no address) │◀── veth ──▶│ tproxy listeners             │
//!   │ policy + tc attach       │            │ table 2023, accept_local     │
//!   └──────────────────────────┘            └──────────────────────────────┘
//! ```
//!
//! The host end stays where the redirect source is; the peer, the listener sockets and the
//! local route live in the namespace. Crossing the namespace boundary is what makes the
//! redirected skb a normal ingress skb before `bpf_sk_assign` runs.
//!
//! # Ownership
//!
//! [`IngressNamespace`] is a guard: creating it creates the named namespace, and dropping
//! it deletes the namespace and with it the peer end of the veth pair. The host end
//! disappears with its peer, so a clean shutdown leaves no half-pair behind. A stale
//! namespace from a crashed run is deleted before a new one is created: daer runs one
//! ingress, and inheriting an older one would inherit its devices and policy state.
//!
//! The mount is private to the daemon. [`isolate_ingress_mounts`] unshares a mount namespace
//! and mounts a tmpfs at `/run/netns`, so the namespace mount is destroyed with the process
//! rather than surviving a `SIGKILL`. The host `/run/netns` is untouched; diagnostics enter
//! the daemon's mount namespace with `nsenter --mount=/proc/<pid>/ns/mnt`.
//!
//! # Privilege
//!
//! Creating and mounting the private namespace and `setns(2)` require `CAP_SYS_ADMIN`.
//! The shipped unit carries it; `daer run --no-datapath` does not touch this module.

use std::fs;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use crate::datapath::{self, DEVICE, DatapathError, PEER};

/// The namespace name.
///
/// It is used inside the daemon's private mount namespace. The host's `ip netns list` does
/// not show it; diagnostics enter the mount namespace at `/proc/<pid>/ns/mnt`.
pub const INGRESS_NETNS: &str = "daer0ns";

/// The peer's IPv4 address inside the ingress namespace.
///
/// It is not used by transparent sockets, which bind original destinations; it exists so
/// replies have an L3 source interface and a route toward the host end. A link-local
/// address would work too, but a fixed private address makes the route and neighbor state
/// easy to identify in a packet capture.
pub const PEER_IPV4: &str = "169.254.0.11";
/// The host-end next hop used by the ingress namespace's default route.
pub const HOST_IPV4: &str = "169.254.0.1";
/// The host-end next hop used by the ingress namespace's IPv6 default route.
pub const HOST_IPV6: &str = "fe80::ecee:eeff:feee:eeee";
/// The peer's IPv6 link-local address, which gives IPv6 replies a source interface.
pub const PEER_IPV6: &str = "fe80::ecee:eeff:feee:eeef";

/// The policy routing table number inside the private ingress namespace (`daer0ns`).
const INGRESS_TABLE: &str = "2023";

/// The iproute2 namespace directory.
///
/// It is a private tmpfs in the daemon's mount namespace, so the mounts created below share
/// the daemon's lifetime rather than the host's.
const NETNS_DIR: &str = "/run/netns";

/// The host path `ip netns` mounts the namespace on.
fn namespace_path(name: &str) -> PathBuf {
    Path::new(NETNS_DIR).join(name)
}

/// Isolates the ingress namespace mounts from the host.
///
/// `ip netns add` creates its mount under `/run/netns`. That mount is not owned by the
/// process: after a `SIGKILL`, it keeps the namespace, the peer and the host end of the veth
/// pair alive. Mounting a private tmpfs at `/run/netns` inside a private mount namespace
/// gives the mount the same lifetime as the daemon: when the process exits, the mount
/// namespace and the tmpfs are destroyed, the last reference to `daer0ns` drops, and the
/// kernel deletes the namespace, its devices and its namespace-local sysctls with it.
///
/// This must run before the daemon creates worker threads. `unshare(CLONE_NEWNS)` changes the
/// mount namespace of the calling thread; a mount made there is not visible to a sibling
/// thread that kept the old namespace. `main` calls it before `block_on_daemon`, so every
/// worker inherits the private namespace. The privileged test harness runs each test on its
/// own thread; a thread that is not in the recorded namespace gets its own private tmpfs,
/// which keeps the tests independent.
///
/// # Errors
///
/// Returns [`DatapathError::Device`] when the mount namespace cannot be unshared or the
/// private tmpfs cannot be mounted.
pub fn isolate_ingress_mounts() -> Result<(), DatapathError> {
    static PRIVATE_NS: Mutex<Option<u64>> = Mutex::new(None);

    let current = mount_namespace_id().map_err(|error| {
        DatapathError::Device(format!("cannot read /proc/thread-self/ns/mnt: {error}"))
    })?;
    let mut private = PRIVATE_NS.lock().map_err(|_| {
        DatapathError::Device("the ingress mount-namespace lock is poisoned".to_owned())
    })?;
    if *private == Some(current) {
        return Ok(());
    }

    isolate().map_err(|error| DatapathError::Device(error.to_string()))?;
    *private = Some(mount_namespace_id().map_err(|error| {
        DatapathError::Device(format!("cannot read the private mount namespace: {error}"))
    })?);
    Ok(())
}

/// The inode of the calling thread's mount namespace.
fn mount_namespace_id() -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata("/proc/thread-self/ns/mnt")?.ino())
}

/// Creates the private mount namespace and its tmpfs.
fn isolate() -> io::Result<()> {
    // SAFETY: `unshare` takes no pointers and only changes the caller's mount namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // A new mount namespace starts as a copy of its parent. Make every mount private so a
    // mount made here cannot propagate back to the host.
    // SAFETY: all pointers are valid for the duration of the call; the kernel reads them
    // only while servicing `mount(2)`.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    // The unit creates `/run/netns` as a RuntimeDirectory; a manual run may not have it.
    fs::create_dir_all(NETNS_DIR)?;
    // SAFETY: source, target and filesystem type are NUL-terminated constants; `options`
    // points to a NUL-terminated `mode=0755` string.
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            c"/run/netns".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=0755".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|octet| format!("{octet:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

const DAEMON_LOCK_PATH: &str = "/run/daer/daer.lock";

/// Exclusive non-blocking process lock proving this process is the sole `daer` daemon.
#[derive(Debug)]
pub(crate) struct DaemonLock {
    _file: File,
}

impl DaemonLock {
    fn acquire() -> Result<Self, DatapathError> {
        Self::acquire_at(Path::new(DAEMON_LOCK_PATH))
    }

    fn acquire_at(path: &Path) -> Result<Self, DatapathError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                DatapathError::Device(format!(
                    "cannot create daemon lock directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|error| {
                DatapathError::Device(format!(
                    "cannot open daemon lock {}: {error}",
                    path.display()
                ))
            })?;
        // SAFETY: `file.as_raw_fd()` is a live descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Err(DatapathError::Device(format!(
                    "another daer daemon is already running (lock held on {})",
                    path.display()
                )));
            }
            return Err(DatapathError::Device(format!(
                "cannot lock {}: {err}",
                path.display()
            )));
        }
        Ok(Self { _file: file })
    }
}

/// A named network namespace owned by this daemon.
#[derive(Debug)]
pub struct IngressNamespace {
    name: String,
    path: PathBuf,
    _lock: DaemonLock,
}

impl IngressNamespace {
    /// Creates a fresh named network namespace directly via `unshare(CLONE_NEWNET)` and
    /// `mount(MS_BIND)` (zero subprocess spawns).
    ///
    /// A namespace with the same name from an earlier crash is detached and unlinked first.
    /// That is deliberate: the devices and policy inside it belong to an ingress that no
    /// longer exists, and adopting them would make the new run inherit stale state.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError::Device`] when the daemon lock is held, the mount namespace
    /// cannot be isolated, or the fresh namespace cannot be created and bind-mounted.
    pub fn create() -> Result<Self, DatapathError> {
        let lock = DaemonLock::acquire()?;
        // The namespace mount has to be private before creating the bind mount. `main` does
        // this before the runtime starts; the call here covers privileged tests and any
        // caller that reaches the guard without going through `main`.
        isolate_ingress_mounts()?;
        let path = namespace_path(INGRESS_NETNS);
        if path.exists() {
            remove_ingress_namespace();
            if path.exists() {
                return Err(DatapathError::Device(format!(
                    "cannot remove the stale ingress namespace {INGRESS_NETNS}; \
                     unmount {} or reboot, then start daer again",
                    path.display()
                )));
            }
        }
        create_named_namespace(&path).map_err(|error| {
            DatapathError::Device(format!(
                "cannot create private ingress namespace {INGRESS_NETNS}: {error}"
            ))
        })?;
        Ok(Self {
            name: INGRESS_NETNS.to_owned(),
            path,
            _lock: lock,
        })
    }

    /// The namespace name, for commands and logs.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Brings one link in this namespace up.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError::Device`] with the failing `ip` command.
    pub fn link_up(&self, link: &str) -> Result<(), DatapathError> {
        let output = self
            .command("ip", &["link", "set", link, "up"])
            .map_err(|error| DatapathError::Device(format!("network namespace: {error}")))?;
        if !output.status.success() {
            return Err(DatapathError::Device(format!(
                "`ip -n {} link set {link} up` failed: {}",
                self.name,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    /// The MAC address of a link inside this namespace.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError::Device`] when the namespace cannot be entered or the link
    /// does not report a six-octet Ethernet address.
    pub fn link_mac(&self, link: &str) -> Result<[u8; 6], DatapathError> {
        self.with(|| datapath::link_mac(link)).map_err(|error| {
            DatapathError::Device(format!(
                "cannot enter {} to read {link}'s MAC: {error}",
                self.name
            ))
        })?
    }

    /// Runs a command inside this namespace and returns its output.
    ///
    /// # Errors
    ///
    /// Returns the `setns(2)` or spawn error. A command that ran and failed is returned in
    /// the [`Output`] so the caller can attach the command line to the error.
    pub fn command(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        self.with(move || {
            Command::new(program)
                .args(args)
                .output()
                .map_err(|error| io::Error::other(format!("cannot run {program}: {error}")))
        })?
    }

    /// Runs an `ip -n <namespace> [family] -batch -` script without an extra `setns` thread.
    fn ip_batch(&self, family: Option<&'static str>, script: &str) -> Result<(), DatapathError> {
        datapath::run_ip_batch_in(Some(&self.name), family, false, script)
    }

    /// Configures `lo`, `daer0peer`, return routes, permanent host neighbors, and the
    /// `iif daer0peer -> table 2023 -> local default dev lo` policy routing inside `daer0ns`
    /// in one IPv4 batch and one best-effort IPv6 batch.
    ///
    /// # Why the rule is keyed by ingress interface, not fwmark
    ///
    /// Every packet arriving on `daer0peer` is a redirected packet, while listener replies
    /// are deliberately marked with `so-mark` so the host treats them as daer's own egress.
    /// A mark-keyed rule inside `daer0ns` would capture those replies back to `lo` instead
    /// of sending them out through `daer0peer` (ADR-0038).
    ///
    /// # Errors
    ///
    /// IPv4 is required. IPv6 is configured best-effort: a host with IPv6 disabled must
    /// still proxy IPv4, so its failure is logged rather than fatal.
    pub fn configure_peer(&self, host_mac: [u8; 6]) -> Result<(), DatapathError> {
        let mac = format_mac(host_mac);
        let ipv4_batch = ingress_ipv4_batch(&mac);
        self.ip_batch(Some("-4"), &ipv4_batch)?;

        // IPv6 follows the same shape. The host end's link-local address is added by
        // `PreparedIngress::prepare`; here the namespace needs its address, default route,
        // permanent neighbor, and table-2023 local delivery policy. A kernel built without
        // IPv6 rejects these commands, and that must not prevent IPv4 proxying.
        let ipv6_batch = ingress_ipv6_batch(&mac);
        if let Err(error) = self.ip_batch(Some("-6"), &ipv6_batch) {
            daer_observe::warn!(
                daer_observe::EventCode::NetnsIpv6Unavailable,
                component = "peer",
                %error,
                "IPv6 ingress configuration is unavailable"
            );
        }
        Ok(())
    }

    /// Writes a sysctl in this namespace, returning its previous value.
    ///
    /// The caller restores the value on drop. `/proc/sys/net` is namespace-scoped, so the
    /// write has to happen from a thread that has entered the namespace.
    ///
    /// # Errors
    ///
    /// Returns the `setns(2)` error, or the read/write error from the sysctl file.
    pub fn write_sysctl(&self, key: &str, value: &str) -> io::Result<Option<String>> {
        let key = key.to_owned();
        let value = value.to_owned();
        self.with(move || -> io::Result<Option<String>> {
            let full = format!("/proc/sys/net/{key}");
            let previous = std::fs::read_to_string(&full).ok();
            std::fs::write(&full, &value)?;
            Ok(previous)
        })?
    }

    /// Runs `f` on a scoped thread that has entered this namespace.
    ///
    /// # Errors
    ///
    /// Returns the `setns(2)` error when the namespace cannot be entered, or an error from
    /// the namespace mount. A panic in `f` is reported as an [`io::Error`] rather than
    /// propagated, because callers are datapath setup paths with their own error type.
    pub fn with<T, F>(&self, f: F) -> io::Result<T>
    where
        T: Send,
        F: FnOnce() -> T + Send,
    {
        let namespace = File::open(&self.path)?;
        let fd = namespace.as_raw_fd();
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    // SAFETY: `fd` refers to the live `/run/netns/<name>` mount for the
                    // duration of this thread; `CLONE_NEWNET` asks the kernel to switch this
                    // thread only, which is why the work runs on a scoped thread rather than
                    // the daemon's main thread.
                    let result = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
                    if result != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(f())
                })
                .join()
                .map_err(|_| io::Error::other("network-namespace thread panicked"))?
        })
    }
}

/// Builds the IPv4 `ip -4 -batch -` script for `daer0ns`.
fn ingress_ipv4_batch(host_mac: &str) -> String {
    format!(
        "link set lo up\n\
         link set {PEER} up\n\
         addr add {PEER_IPV4}/32 dev {PEER}\n\
         route add {HOST_IPV4}/32 dev {PEER} scope link\n\
         route add default via {HOST_IPV4} dev {PEER}\n\
         neigh replace {HOST_IPV4} lladdr {host_mac} dev {PEER} nud permanent\n\
         rule add iif {PEER} table {INGRESS_TABLE}\n\
         route replace local default dev lo table {INGRESS_TABLE}\n"
    )
}

/// Builds the IPv6 `ip -6 -batch -` script for `daer0ns`.
fn ingress_ipv6_batch(host_mac: &str) -> String {
    format!(
        "addr add {PEER_IPV6}/64 dev {PEER} nodad\n\
         route add default via {HOST_IPV6} dev {PEER}\n\
         neigh replace {HOST_IPV6} lladdr {host_mac} dev {PEER} nud permanent\n\
         rule add iif {PEER} table {INGRESS_TABLE}\n\
         route replace local default dev lo table {INGRESS_TABLE}\n"
    )
}

/// Creates a fresh network namespace and bind-mounts it at `path` inside the daemon's
/// private `/run/netns` tmpfs — the exact kernel operations `ip netns add` performs,
/// without spawning a subprocess.
fn create_named_namespace(path: &Path) -> io::Result<()> {
    let _mount_point = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    let path_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid namespace path"))?;
    let mount_result = std::thread::scope(|scope| {
        scope
            .spawn(move || -> io::Result<()> {
                // SAFETY: `unshare(CLONE_NEWNET)` creates a fresh network namespace for this
                // scoped thread only; the daemon's threads remain in the host namespace.
                if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: Both pointers are valid NUL-terminated paths for the duration of the call.
                if unsafe {
                    libc::mount(
                        c"/proc/thread-self/ns/net".as_ptr(),
                        path_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
            .join()
            .map_err(|_| io::Error::other("network-namespace creation thread panicked"))?
    });
    if let Err(error) = mount_result {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

/// Detaches and unlinks the named ingress namespace directly via `umount2(MNT_DETACH)` and
/// `unlink(2)`, avoiding a subprocess spawn during teardown.
///
/// The function is idempotent so the RAII guard and partial-creation paths can both call it.
pub(crate) fn remove_ingress_namespace() {
    let path = namespace_path(INGRESS_NETNS);
    if !path.exists() {
        return;
    }

    // The namespace is a bind mount created by `ip netns add`; a plain `remove_file` would
    // fail with EBUSY. `MNT_DETACH` is the exact syscall `ip netns del` issues.
    if let Ok(path_c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
        // SAFETY: `path_c` is a valid NUL-terminated path for the duration of the call.
        unsafe {
            libc::umount2(path_c.as_ptr(), libc::MNT_DETACH);
        }
    }
    let remove_result = std::fs::remove_file(&path);
    if path.exists() {
        let error = remove_result
            .err()
            .map_or_else(|| "stale mount remains".to_owned(), |err| err.to_string());
        daer_observe::warn!(daer_observe::EventCode::NetnsCleanupFailed,
            %error,
            path = %path.display(),
            "could not remove the ingress namespace mount; a stale mount may remain"
        );
    }
}

impl Drop for IngressNamespace {
    fn drop(&mut self) {
        datapath::delete_device_if_exists(datapath::DEVICE);
        remove_ingress_namespace();
    }
}

/// Everything the host needs after the private ingress has been prepared.
#[derive(Debug)]
pub struct PreparedIngress {
    /// The namespace guard. Hold it for the daemon's lifetime; dropping it tears down the
    /// peer device and the namespace.
    pub namespace: Arc<IngressNamespace>,
    /// The peer MAC captured inside the private ingress namespace.
    pub peer_mac: [u8; 6],
    /// The host-side `daer0` ifindex, the datapath's redirect target.
    pub device_ifindex: u32,
}

impl PreparedIngress {
    /// Creates the namespace first, creates the veth pair with the peer already inside it,
    /// configures all per-device sysctls, and installs the namespace's return routes and
    /// `table 2023` local-delivery policy.
    ///
    /// # Errors
    ///
    /// Returns [`DatapathError`] naming the failing step. A partially prepared namespace is
    /// removed by its guard on drop; the host end and every namespace-scoped sysctl, route,
    /// and policy rule vanish atomically with the namespace.
    pub fn prepare() -> Result<Self, DatapathError> {
        const INGRESS_KNOBS: &[(&str, &str)] = &[
            ("ipv4/conf/all/rp_filter", "0"),
            ("ipv4/conf/all/arp_filter", "0"),
            ("ipv4/conf/daer0peer/rp_filter", "0"),
            ("ipv4/conf/daer0peer/accept_local", "1"),
            ("ipv4/conf/daer0peer/arp_filter", "0"),
            ("ipv4/conf/daer0peer/forwarding", "1"),
            ("ipv6/conf/daer0peer/disable_ipv6", "0"),
            ("ipv6/conf/daer0peer/forwarding", "1"),
        ];

        // Host forwarding and martian settings are the operator's. Check them before creating
        // a device or changing a route; the daemon does not mutate global policy to work.
        datapath::check_host_sysctls()?;

        // The namespace exists before the pair. `create_device_pair` places the peer inside
        // it in the same netlink operation that creates the host end and brings `daer0` up.
        let namespace = IngressNamespace::create()?;
        datapath::create_device_pair(namespace.name())?;
        let device_mac = datapath::link_mac(DEVICE)?;
        let device_ifindex = datapath::ifindex(DEVICE)?;

        // Configure host-side `daer0` sysctls (including enabling IPv6 before adding its
        // link-local next-hop address).
        datapath::apply_host_device_sysctls()?;
        if let Err(error) = datapath::add_ipv6_link_local(DEVICE) {
            daer_observe::warn!(daer_observe::EventCode::NetnsIpv6Unavailable, component = "host_nexthop", %error, "IPv6 host-side next hop is unavailable");
        }

        // Single `setns(2)` thread to capture `daer0peer`'s MAC and apply every
        // namespace-scoped sysctl (including `disable_ipv6 = 0` before IPv6 batch setup).
        let ns_name = namespace.name().to_owned();
        let (peer_mac, ipv6_warnings) = namespace
            .with(move || -> Result<([u8; 6], Vec<String>), DatapathError> {
                let peer_mac = datapath::link_mac(PEER)?;
                let mut warnings = Vec::new();
                for (key, value) in INGRESS_KNOBS {
                    let full = format!("/proc/sys/net/{key}");
                    if let Err(error) = std::fs::write(&full, value) {
                        if key.starts_with("ipv6/") {
                            warnings.push(format!("{full}: {error}"));
                            continue;
                        }
                        return Err(DatapathError::Device(format!(
                            "cannot write net/{key} = {value} in {ns_name}: {error}"
                        )));
                    }
                }
                Ok((peer_mac, warnings))
            })
            .map_err(|error| {
                DatapathError::Device(format!(
                    "cannot enter {} to configure peer sysctls and read MAC: {error}",
                    namespace.name()
                ))
            })??;
        for error in ipv6_warnings {
            daer_observe::warn!(
                daer_observe::EventCode::DatapathIpv6Unavailable,
                component = "sysctl",
                %error,
                "IPv6 sysctl is unavailable; continuing with IPv4"
            );
        }

        // Brings `lo` and `daer0peer` up and installs IPv4/IPv6 routes, permanent neighbors,
        // and `iif daer0peer -> table 2023 -> local default` policy routing.
        namespace.configure_peer(device_mac)?;

        Ok(Self {
            namespace: Arc::new(namespace),
            peer_mac,
            device_ifindex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_namespace_path_is_the_iproute2_mount_point() {
        assert_eq!(
            namespace_path(INGRESS_NETNS),
            Path::new("/run/netns/daer0ns")
        );
    }

    #[test]
    fn a_neighbor_mac_is_formatted_for_ip_neigh() {
        assert_eq!(
            format_mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            "02:00:00:00:00:01"
        );
    }

    #[test]
    fn ingress_policy_rules_are_keyed_by_iif_not_fwmark() {
        // Falsifier for the listener-reply loop (ADR-0038): a mark-keyed rule inside
        // `daer0ns` captures daer's own marked replies back to `lo`. Both families must key
        // table 2023 on `iif daer0peer`, never `fwmark`, and must not prefix `-4`/`-6` inside
        // batch lines (iproute2 requires the family flag on the CLI).
        for batch in [
            ingress_ipv4_batch("02:00:00:00:00:01"),
            ingress_ipv6_batch("02:00:00:00:00:01"),
        ] {
            assert!(
                batch.contains("rule add iif daer0peer table 2023"),
                "{batch}"
            );
            assert!(
                batch.contains("route replace local default dev lo table 2023"),
                "{batch}"
            );
            assert!(
                !batch.contains("fwmark"),
                "mark-keyed rule would loop listener replies: {batch}"
            );
            for line in batch.lines() {
                assert!(
                    !line.starts_with("-4 ") && !line.starts_with("-6 "),
                    "ip -batch lines must start with the object name, not family flag: {line}"
                );
            }
        }
        assert!(
            ingress_ipv4_batch("02:00:00:00:00:01").contains("link set lo up"),
            "loopback must be brought up before local delivery"
        );
    }

    #[test]
    fn daemon_lock_is_exclusive_and_released_on_drop() {
        let dir = std::env::temp_dir().join(format!("daer-lock-test-{}", std::process::id()));
        let lock_path = dir.join("daer.lock");
        let first = DaemonLock::acquire_at(&lock_path).expect("first lock succeeds");
        let err = DaemonLock::acquire_at(&lock_path).expect_err("second lock must fail");
        assert!(err.to_string().contains("already running"), "{err}");
        drop(first);
        let reacquired =
            DaemonLock::acquire_at(&lock_path).expect("lock succeeds after first is dropped");
        drop(reacquired);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
