// SPDX-License-Identifier: AGPL-3.0-only

//! Async NDJSON v1 client over Unix domain sockets (ADR-0068).

use std::path::{Path, PathBuf};
use std::time::Duration;

use daer_ipc::{Request, Response, decode_response_line, encode_line};
#[cfg(test)]
use daer_ipc::{StreamFrame, decode_stream_frame_line};
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

const STANDARD_CLIENT_TIMEOUT: Duration = Duration::from_secs(6);
const LONG_RUNNING_CLIENT_TIMEOUT: Duration = Duration::from_secs(35);

/// Sends one unary request to `socket` and parses the NDJSON response line.
///
/// # Errors
///
/// Returns an error on connection failure, timeout, or invalid JSON framing.
pub async fn send_unary(socket: &Path, request: &Request) -> anyhow::Result<Response> {
    let timeout = match request.resolve() {
        Ok(method) if method.is_long_running() => LONG_RUNNING_CLIENT_TIMEOUT,
        _ => STANDARD_CLIENT_TIMEOUT,
    };
    tokio::time::timeout(timeout, exchange_once(socket, request))
        .await
        .map_err(|_| anyhow::anyhow!("IPC request to {} timed out", socket.display()))?
}

async fn exchange_once(socket: &Path, request: &Request) -> anyhow::Result<Response> {
    let stream = UnixStream::connect(socket).await.map_err(|error| {
        anyhow::anyhow!(
            "cannot connect to {}: {error}; is `daer run` running?",
            socket.display()
        )
    })?;
    let (reader, mut writer) = stream.into_split();
    let encoded = encode_line(request)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader);
    let mut line = String::new();
    let read = lines.read_line(&mut line).await?;
    if read == 0 {
        anyhow::bail!("{} closed without returning a response", socket.display());
    }
    decode_response_line(line.as_bytes()).map_err(|error| {
        anyhow::anyhow!(
            "{} returned invalid IPC response: {error}",
            socket.display()
        )
    })
}

/// Issues a read-only IPC call, trying `status.sock` first and falling back to
/// `admin.sock` when a non-root `DAER_ADMIN_GROUP` operator invokes a default-path read.
///
/// When `DAER_STATUS_SOCKET` is explicitly overridden (tests/custom paths), only that
/// path is tried so isolation tests observe the exact socket permissions.
///
/// Returns `(socket_path_that_answered, typed_result)`.
pub async fn call_read<T: DeserializeOwned>(request: &Request) -> anyhow::Result<(PathBuf, T)> {
    let explicit = std::env::var_os(super::STATUS_SOCKET_ENV).is_some();
    let status_path = super::status_socket_path();

    match UnixStream::connect(&status_path).await {
        Ok(stream) => {
            let response = exchange_on_stream(stream, &status_path, request).await?;
            let result = response.into_result().map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok((status_path, result))
        }
        Err(error) if !explicit && error.kind() == std::io::ErrorKind::PermissionDenied => {
            let admin_path = super::admin_socket_path();
            if let Ok(stream) = UnixStream::connect(&admin_path).await {
                let response = exchange_on_stream(stream, &admin_path, request).await?;
                let result = response.into_result().map_err(|e| anyhow::anyhow!("{e}"))?;
                return Ok((admin_path, result));
            }
            anyhow::bail!(
                "cannot connect to {}: {error}; is `daer run` running?",
                status_path.display()
            );
        }
        Err(error) => {
            anyhow::bail!(
                "cannot connect to {}: {error}; is `daer run` running?",
                status_path.display()
            );
        }
    }
}

/// Issues an administrative IPC call against `/run/daer/admin.sock` (or `DAER_ADMIN_SOCKET`).
pub async fn call_admin<T: DeserializeOwned>(request: &Request) -> anyhow::Result<T> {
    let path = super::admin_socket_path();
    call_on(&path, request).await
}

/// Issues a typed unary IPC call against an explicit socket path.
pub async fn call_on<T: DeserializeOwned>(socket: &Path, request: &Request) -> anyhow::Result<T> {
    let response = send_unary(socket, request).await?;
    response
        .into_result()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

async fn exchange_on_stream(
    stream: UnixStream,
    path: &Path,
    request: &Request,
) -> anyhow::Result<Response> {
    let timeout = match request.resolve() {
        Ok(method) if method.is_long_running() => LONG_RUNNING_CLIENT_TIMEOUT,
        _ => STANDARD_CLIENT_TIMEOUT,
    };
    tokio::time::timeout(timeout, async move {
        let (reader, mut writer) = stream.into_split();
        let encoded = encode_line(request)?;
        writer.write_all(&encoded).await?;
        writer.flush().await?;
        let mut lines = BufReader::new(reader);
        let mut line = String::new();
        let read = lines.read_line(&mut line).await?;
        if read == 0 {
            anyhow::bail!("{} closed without returning a response", path.display());
        }
        decode_response_line(line.as_bytes()).map_err(|error| {
            anyhow::anyhow!("{} returned invalid IPC response: {error}", path.display())
        })
    })
    .await
    .map_err(|_| anyhow::anyhow!("IPC request to {} timed out", path.display()))?
}

/// Connected server-push subscription reader (used by tests).
#[cfg(test)]
pub struct StreamSubscription {
    ack: Response,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    _writer: tokio::net::unix::OwnedWriteHalf,
}

#[cfg(test)]
impl StreamSubscription {
    /// Connects to `socket`, sends a `subscribe.*` request, and awaits the initial ack.
    pub async fn connect(socket: &Path, request: &Request) -> anyhow::Result<Self> {
        let stream = UnixStream::connect(socket).await?;
        let (reader, mut writer) = stream.into_split();
        writer.write_all(&encode_line(request)?).await?;
        writer.flush().await?;

        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let read = tokio::time::timeout(STANDARD_CLIENT_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for subscription ack"))??;
        if read == 0 {
            anyhow::bail!("socket closed before subscription ack");
        }
        let ack = decode_response_line(line.as_bytes())?;
        if !ack.ok {
            let err = ack.error.map_or_else(
                || "subscription rejected".to_owned(),
                |e| format!("[{}] {}", e.code, e.message),
            );
            anyhow::bail!("{err}");
        }
        Ok(Self {
            ack,
            reader,
            _writer: writer,
        })
    }

    /// The initial acknowledgment envelope returned by the daemon.
    #[must_use]
    pub fn ack(&self) -> &Response {
        &self.ack
    }

    /// Reads the next NDJSON stream frame, or `None` on EOF.
    pub async fn next_frame(&mut self) -> anyhow::Result<Option<StreamFrame>> {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).await?;
        if read == 0 {
            return Ok(None);
        }
        Ok(Some(decode_stream_frame_line(line.as_bytes())?))
    }
}
