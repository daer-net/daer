// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 6455 framing as a byte stream, over netune's message-oriented `WsStream`.
//!
//! # Why an adapter is needed at all
//!
//! netune's `WsStream` is message-oriented on purpose: `send`/`receive` deal in
//! [`WsMessage`]s, and the heartbeat/close state machine lives in `WsSession`. That is the
//! right shape for an application protocol. A proxy transport is a *byte* stream carried in
//! binary frames, so it needs the opposite: `AsyncWrite::poll_write(&[u8])` becomes one
//! binary message, and inbound binary messages are decoded into a read buffer.
//!
//! This is exactly what Xray's `websocket` transport does, and it is what makes
//! `vless`-over-`ws`-over-TLS work with any panel's node.
//!
//! # What the adapter must not do
//!
//! * **Coalesce reads across frames.** A frame boundary is not a message boundary for this
//!   protocol, but it *is* a flush point for the peer: reading exactly one frame at a time
//!   keeps a `ClientHello` that arrives in one frame from being merged with a later record
//!   the caller is not expecting yet.
//! * **Forward control frames as data.** netune answers pings and completes the close
//!   handshake itself; forwarding a ping's payload as payload would corrupt the stream.
//! * **Fragment on write.** One `poll_write` is one binary frame. Splitting a caller's bytes
//!   across frames is legal on the wire but makes the peer's `Xray` reader re-assemble
//!   something it does not have to.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use netune::{Transport, WsMessage, WsStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A byte stream over WebSocket binary frames.
pub struct WsByteStream<S> {
    inner: FrameIo<S>,
    /// Bytes of the current inbound message that the caller has not consumed yet.
    read_buf: Bytes,
    /// Set when either endpoint initiates close.
    closed: bool,
}

impl<S> std::fmt::Debug for WsByteStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsByteStream")
            .field("pending_read", &self.read_buf.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl<S> WsByteStream<S> {
    /// Wraps an upgraded stream and whatever the server sent after its `101`.
    #[must_use]
    pub(crate) fn new(inner: WsStream<S>) -> Self {
        Self {
            inner: FrameIo::Idle(Box::new(inner)),
            read_buf: Bytes::new(),
            closed: false,
        }
    }
}

type PendingSend<S> =
    Pin<Box<dyn Future<Output = Result<Box<WsStream<S>>, netune::NetError>> + Send>>;

// WsStream retains unsent bytes on cancellation. Polling a fresh send would
// append a second frame. Keep the operation that owns the stream until it finishes.
enum FrameIo<S> {
    Idle(Box<WsStream<S>>),
    Sending(PendingSend<S>),
    Failed,
}

impl<S: Transport + 'static> FrameIo<S> {
    fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<&mut WsStream<S>>> {
        if let Self::Sending(send) = self {
            match ready!(send.as_mut().poll(cx)) {
                Ok(stream) => *self = Self::Idle(stream),
                Err(error) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(ws_io_error(error)));
                }
            }
        }
        match self {
            Self::Idle(stream) => Poll::Ready(Ok(stream)),
            _ => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn start_send(&mut self, message: WsMessage) -> std::io::Result<()> {
        let Self::Idle(mut stream) = std::mem::replace(self, Self::Failed) else {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        };
        *self = Self::Sending(Box::pin(async move {
            stream.send(message).await?;
            Ok(stream)
        }));
        Ok(())
    }
}

impl<S: Transport + 'static> Transport for WsByteStream<S> {}

impl<S: Transport + 'static> AsyncRead for WsByteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let take = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf[..take]);
                this.read_buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }

            // `receive` is `async`; poll it as a future so the read stays cancel-safe. A
            // message that has been decoded into `read_buf` is never lost: the buffer is
            // checked first on every entry to this loop.
            let stream = ready!(this.inner.poll_idle(cx))?;
            let mut future = std::pin::pin!(stream.receive());
            match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(ws_io_error(error)));
                }
                Poll::Ready(Ok(None)) => {
                    this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(message))) => match message {
                    WsMessage::Binary(payload) => {
                        this.read_buf = payload;
                    }
                    // A proxy transport carries binary only. A text message on this stream
                    // is the peer speaking a different protocol — reporting it is better
                    // than appending its bytes to the tunnel.
                    WsMessage::Text(text) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "the WebSocket peer sent a text message ({:?}) on a transport \
                                 that carries binary frames only",
                                text.chars().take(32).collect::<String>()
                            ),
                        )));
                    }
                    // Control frames were already answered by `WsStream`; a `Close` that
                    // reaches here is the peer's own close and ends the stream.
                    WsMessage::Close(_) => {
                        this.closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    WsMessage::Ping(_) | WsMessage::Pong(_) => {}
                },
            }
        }
    }
}

impl<S: Transport + 'static> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.inner.poll_idle(cx))?;
        if this.closed {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.inner
            .start_send(WsMessage::Binary(Bytes::copy_from_slice(buf)))?;
        // One buffered frame is accepted. Flush, read or the next write drives
        // its remaining bytes before another message can enter the codec.
        if let Poll::Ready(result) = this.inner.poll_idle(cx) {
            result?;
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().inner.poll_idle(cx).map_ok(|_| ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        ready!(this.inner.poll_idle(cx))?;
        if !this.closed {
            this.inner
                .start_send(WsMessage::Close(Some(netune::CloseReason::new(
                    netune::CloseCode::NORMAL,
                    "the proxy session ended",
                ))))?;
            this.closed = true;
        }
        this.inner.poll_idle(cx).map_ok(|_| ())
    }
}

/// Preserves OS I/O error kinds surfaced by `netune::WsStream` as `NetError::Io`.
fn ws_io_error(error: netune::NetError) -> std::io::Error {
    match error {
        netune::NetError::Io(io_err) => io_err,
        other => std::io::Error::other(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The trait bounds the composition needs, asserted at compile time.
    ///
    /// `WsByteStream` is what the security layer receives, so it has to be a `Transport`;
    /// a missing `AsyncRead` impl would otherwise surface as a `ws` node that cannot be
    /// built at all.
    const fn _assert_transport<T: Transport>() {}

    #[test]
    fn a_byte_stream_over_websocket_is_a_transport() {
        _assert_transport::<WsByteStream<Box<dyn Transport>>>();
    }

    #[tokio::test]
    async fn backpressure_cannot_duplicate_a_binary_frame_or_truncate_close() {
        use netune_ws::{FrameDecoder, Opcode, Role};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Even the mask does not fit. Each send must survive multiple polls.
        let (client, mut peer) = tokio::io::duplex(2);
        let mut stream = WsByteStream::new(WsStream::new(
            netune::Untapped(client),
            bytes::BytesMut::new(),
            None,
            netune::WsLimits::default(),
        ));
        let send = async move {
            stream.write_all(b"first").await.expect("first");
            stream.write_all(b"second").await.expect("second");
            stream.flush().await.expect("flush");
            stream.shutdown().await.expect("close");
            stream.shutdown().await.expect("idempotent close");
        };
        let mut wire = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_, read) = tokio::join!(send, peer.read_to_end(&mut wire));
            read.expect("read frames");
        })
        .await
        .expect("writes must make progress");
        let mut wire = bytes::BytesMut::from(&wire[..]);
        for expected in [b"first".as_slice(), b"second"] {
            let frame = FrameDecoder::decode(&mut wire, Role::Server, 128)
                .expect("valid frame")
                .expect("complete frame");
            assert_eq!(frame.opcode, Opcode::Binary);
            assert_eq!(frame.payload, expected);
        }
        let close = FrameDecoder::decode(&mut wire, Role::Server, 128)
            .expect("valid close")
            .expect("complete close");
        assert_eq!(close.opcode, Opcode::Close);
        assert!(wire.is_empty(), "unexpected extra frame bytes");
    }

    #[tokio::test]
    async fn flush_reports_a_peer_lost_mid_frame_and_prevents_reuse() {
        use tokio::io::AsyncWriteExt;
        let (client, peer) = tokio::io::duplex(2);
        let mut stream = WsByteStream::new(WsStream::new(
            netune::Untapped(client),
            bytes::BytesMut::new(),
            None,
            netune::WsLimits::default(),
        ));
        stream
            .write_all(b"partial")
            .await
            .expect("one frame accepted");
        drop(peer);
        let flush_err = stream.flush().await.expect_err("peer dropped mid-frame");
        assert_eq!(
            flush_err.kind(),
            std::io::ErrorKind::BrokenPipe,
            "post-upgrade WebSocket I/O errors must preserve their OS ErrorKind: {flush_err}"
        );
        assert_eq!(
            stream
                .write(b"retry")
                .await
                .expect_err("broken stream")
                .kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
}
