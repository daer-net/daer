// SPDX-License-Identifier: AGPL-3.0-only

//! Unified local Unix-socket IPC plane (`daer-ipc` v1, ADR-0068).
//!
//! Two role-scoped Unix sockets speak one versioned NDJSON protocol:
//!
//! * `/run/daer/status.sock` (`0600`, opt-in `DAER_STATUS_GROUP` → `0660`): read-only
//!   monitoring, inventory, active flows, live route simulation, and metric/event streams.
//! * `/run/daer/admin.sock` (`0600`, opt-in `DAER_ADMIN_GROUP` → `0660`): full superset
//!   of `status.sock` plus audited runtime control (`election.*`, `flows.close`,
//!   `daemon.reload`).

pub mod client;
pub mod events;
pub mod server;

use std::ffi::CString;
use std::path::{Path, PathBuf};

/// Environment variable overriding the read-only status socket path (primarily for tests).
pub const STATUS_SOCKET_ENV: &str = "DAER_STATUS_SOCKET";

/// Environment variable overriding the read-write admin socket path (primarily for tests).
pub const ADMIN_SOCKET_ENV: &str = "DAER_ADMIN_SOCKET";

/// Opt-in group delegation for read-only `/run/daer/status.sock`.
pub const STATUS_GROUP_ENV: &str = "DAER_STATUS_GROUP";

/// Opt-in group delegation for read-write `/run/daer/admin.sock`.
pub const ADMIN_GROUP_ENV: &str = "DAER_ADMIN_GROUP";

/// Effective read-only status socket path.
#[must_use]
pub fn status_socket_path() -> PathBuf {
    std::env::var_os(STATUS_SOCKET_ENV).map_or_else(
        || PathBuf::from(daer_ipc::STATUS_SOCKET_PATH),
        PathBuf::from,
    )
}

/// Effective read-write admin socket path.
#[must_use]
pub fn admin_socket_path() -> PathBuf {
    std::env::var_os(ADMIN_SOCKET_ENV)
        .map_or_else(|| PathBuf::from(daer_ipc::ADMIN_SOCKET_PATH), PathBuf::from)
}

/// Resolves an optional Unix group name from `env_var` using thread-safe `getgrnam_r`.
#[must_use]
pub fn group_gid_from_env(env_var: &str) -> Option<libc::gid_t> {
    let name = std::env::var(env_var).ok()?;
    if name.is_empty() {
        return None;
    }
    lookup_gid(&name)
}

fn lookup_gid(name: &str) -> Option<libc::gid_t> {
    let name = CString::new(name).ok()?;
    let mut buffer = vec![0u8; 4096];
    let mut group = std::mem::MaybeUninit::<libc::group>::zeroed();
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: all pointers remain valid across `getgrnam_r`; `buffer` is writable and
    // `group` is zero-initialized storage populated when `result` is non-null.
    let code = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            group.as_mut_ptr(),
            buffer.as_mut_ptr().cast::<libc::c_char>(),
            buffer.len(),
            &mut result,
        )
    };
    if code == 0 && !result.is_null() {
        // SAFETY: `getgrnam_r` returned 0 with a non-null `result` pointing at `group`.
        Some(unsafe { group.assume_init() }.gr_gid)
    } else {
        None
    }
}

/// Applies opt-in socket and runtime-directory delegation permissions (ADR-0068).
///
/// * Neither group present → directory remains `0700`, both sockets remain `0600`.
/// * One group present (or both resolve to the same GID) → directory becomes `0710 root:<gid>`
///   (search-only for group), delegated socket(s) become `0660 root:<gid>`.
/// * Two distinct groups present → directory becomes `0711` (search-only, never listable),
///   each socket becomes `0660 root:<its-group>`, while private files (`state.json`,
///   `events.jsonl`, `daer.lock`) stay `0600 root:root`.
pub fn apply_delegation(
    runtime_dir: Option<&Path>,
    status_socket: Option<(&Path, Option<libc::gid_t>)>,
    admin_socket: Option<(&Path, Option<libc::gid_t>)>,
) -> std::io::Result<()> {
    use std::os::unix::fs::{PermissionsExt as _, chown};

    let status_gid = status_socket.and_then(|(_, gid)| gid);
    let admin_gid = admin_socket.and_then(|(_, gid)| gid);

    if let Some((path, Some(gid))) = status_socket {
        chown(path, None, Some(gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    }
    if let Some((path, Some(gid))) = admin_socket {
        chown(path, None, Some(gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    }

    if let Some(dir) = runtime_dir {
        match (status_gid, admin_gid) {
            (None, None) => {}
            (Some(gid), None) | (None, Some(gid)) => {
                chown(dir, None, Some(gid))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o710))?;
            }
            (Some(a), Some(b)) if a == b => {
                chown(dir, None, Some(a))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o710))?;
            }
            (Some(_), Some(_)) => {
                // Two distinct groups: search-only traversal (`--x`), no directory listing.
                // Every file inside remains `0600` except the explicitly delegated `0660` sockets.
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711))?;
            }
        }
    }
    Ok(())
}

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}
