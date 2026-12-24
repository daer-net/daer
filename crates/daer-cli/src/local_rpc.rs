// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded one-request Unix socket services. Each endpoint owns its own budget.

use std::future::Future;
use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::{JoinHandle, JoinSet};

const CLIENTS: usize = 16;
const DEADLINE: Duration = Duration::from_secs(5);

pub(crate) struct Bound {
    listener: std::os::unix::net::UnixListener,
    owner: SocketPath,
}

struct SocketPath {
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

pub(crate) fn spawn<F, Fut>(
    Bound { listener, owner }: Bound,
    endpoint: &'static str,
    handler: F,
) -> Option<JoinHandle<()>>
where
    F: Fn(UnixStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = match listener
        .set_nonblocking(true)
        .and_then(|()| UnixListener::from_std(listener))
    {
        Ok(listener) => listener,
        Err(error) => {
            daer_observe::warn!(daer_observe::EventCode::LocalRpcFailed,
                endpoint, %error, "local socket initialization failed");
            return None;
        }
    };
    Some(tokio::spawn(async move {
        let _owner = owner;
        serve(listener, endpoint, handler, CLIENTS, DEADLINE).await;
    }))
}

async fn serve<F, Fut>(
    listener: UnixListener,
    endpoint: &'static str,
    handler: F,
    limit: usize,
    deadline: Duration,
) where
    F: Fn(UnixStream) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            result = requests.join_next(), if !requests.is_empty() => {
                if let Some(Err(error)) = result {
                    daer_observe::warn!(daer_observe::EventCode::LocalRpcFailed, endpoint, %error, "local request task failed");
                }
            }
            result = listener.accept(), if requests.len() < limit => match result {
                Ok((stream, _)) => {
                    let request = handler(stream);
                    requests.spawn(async move {
                        if tokio::time::timeout(deadline, request).await.is_err() {
                            daer_observe::warn!(daer_observe::EventCode::LocalRpcTimeout, endpoint, "local request timed out");
                        }
                    });
                }
                Err(error) => {
                    daer_observe::warn!(daer_observe::EventCode::LocalRpcFailed, endpoint, %error, "local accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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

    #[tokio::test]
    async fn stalled_client_releases_the_only_slot_and_shutdown_cancels_children() {
        let path = std::env::temp_dir().join(format!("daer-rpc-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).expect("listen");
        let (started, mut admissions) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(serve(
            listener,
            "test",
            move |mut stream| {
                started.send(()).expect("notify");
                async move {
                    let _ = stream.read_u8().await;
                }
            },
            1,
            Duration::from_millis(250),
        ));
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut first = UnixStream::connect(&path).await.expect("first");
            admissions.recv().await.expect("accepted");
            let mut second = UnixStream::connect(&path).await.expect("second");
            assert!(
                tokio::time::timeout(Duration::from_millis(20), admissions.recv())
                    .await
                    .is_err(),
                "second must queue"
            );
            admissions.recv().await.expect("slot released by timeout");
            assert_eq!(first.read(&mut [0]).await.expect("closed"), 0);
            second.write_u8(1).await.expect("finish");
            let mut third = UnixStream::connect(&path).await.expect("third");
            admissions.recv().await.expect("new client");
            task.abort();
            let _ = task.await;
            assert_eq!(third.read(&mut [0]).await.expect("cancelled"), 0);
        })
        .await
        .expect("bounded service");
        std::fs::remove_file(path).expect("cleanup");
    }
}
