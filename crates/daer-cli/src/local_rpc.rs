// SPDX-License-Identifier: AGPL-3.0-only

//! Private Unix-socket binding with inode-verified cleanup on drop.

use std::os::unix::fs::MetadataExt as _;

/// A bound Unix socket paired with an inode-checked path guard.
pub(crate) struct Bound {
    listener: std::os::unix::net::UnixListener,
    owner: SocketPath,
}

impl Bound {
    /// Splits the bound listener from its RAII unlink guard.
    pub(crate) fn into_parts(self) -> (std::os::unix::net::UnixListener, SocketPath) {
        (self.listener, self.owner)
    }
}

/// Removes the socket path on drop only if its `(dev, ino)` still matches the bound inode.
pub(crate) struct SocketPath {
    path: std::path::PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && (meta.dev(), meta.ino()) == self.identity
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Replaces any stale socket at `path`, binds a fresh Unix listener, and restricts it to `0600`.
pub(crate) fn bind_private(path: &std::path::Path) -> std::io::Result<Bound> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "expected a Unix socket",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    let owner = SocketPath {
        path: path.to_owned(),
        identity: (meta.dev(), meta.ino()),
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(Bound { listener, owner })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bound_socket_is_removed_on_shutdown() {
        let dir = test_support::Scratch::new("rpc");
        let path = dir.path().join("rpc");
        drop(bind_private(&path).expect("bind"));
        assert!(!path.exists());
        let listener = bind_private(&path).expect("rebind");
        std::fs::remove_file(&path).expect("unlink");
        std::fs::write(&path, "keep").expect("replacement");
        drop(listener);
        assert!(bind_private(&path).is_err());
        assert_eq!(std::fs::read(&path).expect("replacement survives"), b"keep");
    }
}
