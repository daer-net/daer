// SPDX-License-Identifier: AGPL-3.0-only

//! XUDP (`mux.cool` UDP-over-stream) datagram framing for VLESS Vision nodes.
//!
//! # Wire format
//!
//! Xray carries UDP over a VLESS Vision node via `Command::Mux` (`0x03`, targeting the
//! implicit `v1.mux.cool` mux worker with Vision addons). Each datagram travels in a
//! `mux.cool` frame:
//!
//! ```text
//!   frame:    [meta_len 2 BE] [metadata…] ([payload_len 2 BE] [payload…])?
//!   New:      [id 2 BE] [status = 0x01] [opt = 0x01] [net = 0x02] [port 2 BE] [ATYP 1] [addr…] [global_id 8]
//!   Keep:     [id 2 BE] [status = 0x02] [opt = 0x01]
//!   End:      [id 2 BE] [status = 0x03] [opt]
//!   KeepAlive:[id 2 BE] [status = 0x04] [opt]
//! ```
//!
//! `global_id` is an 8-byte cone-NAT identifier unique to this UDP session. The underlying
//! stream is split into independent read and write halves so concurrent `send` and `recv`
//! tasks never contend on a shared lock.

use std::io;

use netune::{DatagramTransport, Transport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::vless::Address;

/// Fixed sub-session ID on a dedicated single-flow XUDP stream.
const SESSION_ID: u16 = 1;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_KEEP_ALIVE: u8 = 0x04;

const OPTION_DATA: u8 = 0x01;
const OPTION_ERROR: u8 = 0x02;
const NETWORK_UDP: u8 = 0x02;

/// Xray's `common/buf.Size` is 8192 bytes.
const MAX_XUDP_DATAGRAM_SIZE: usize = 8192;

struct XudpReader {
    read: ReadHalf<Box<dyn Transport>>,
    closed: bool,
}

struct XudpWriter {
    write: WriteHalf<Box<dyn Transport>>,
    address: Address,
    port: u16,
    global_id: [u8; 8],
    opened: bool,
}

/// A single-peer UDP session carried over Xray's XUDP (`mux.cool`) framing.
pub(super) struct XudpDatagramSession {
    reader: Mutex<XudpReader>,
    writer: Mutex<XudpWriter>,
}

impl std::fmt::Debug for XudpDatagramSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XudpDatagramSession")
            .finish_non_exhaustive()
    }
}

impl XudpDatagramSession {
    /// Wraps a VLESS `Command::Mux` stream (with its response header already wrapped) for
    /// carrying UDP datagrams to `(address, port)`.
    pub(super) fn new(stream: Box<dyn Transport>, address: Address, port: u16) -> io::Result<Self> {
        let mut global_id = [0u8; 8];
        getrandom::fill(&mut global_id)
            .map_err(|e| io::Error::other(format!("XUDP global ID: {e}")))?;
        if global_id == [0; 8] {
            return Err(io::Error::other("XUDP global ID must be nonzero"));
        }
        Ok(Self::with_global_id(stream, address, port, global_id))
    }

    /// Deterministic constructor for unit tests asserting exact wire bytes.
    #[must_use]
    fn with_global_id(
        stream: Box<dyn Transport>,
        address: Address,
        port: u16,
        global_id: [u8; 8],
    ) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(XudpReader {
                read,
                closed: false,
            }),
            writer: Mutex::new(XudpWriter {
                write,
                address,
                port,
                global_id,
                opened: false,
            }),
        }
    }
}

/// Encodes an XUDP `New` frame carrying `payload`.
fn encode_new_frame(
    session_id: u16,
    address: &Address,
    port: u16,
    global_id: [u8; 8],
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "an XUDP datagram cannot exceed 65535 bytes",
        )
    })?;
    let mut meta = Vec::with_capacity(4 + 1 + 2 + 1 + 32 + 8);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(STATUS_NEW);
    meta.push(OPTION_DATA);
    meta.push(NETWORK_UDP);
    meta.extend_from_slice(&port.to_be_bytes());
    address.encode(&mut meta);
    meta.extend_from_slice(&global_id);

    let meta_len = u16::try_from(meta.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XUDP metadata exceeds 65535 bytes",
        )
    })?;

    let mut frame = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    frame.extend_from_slice(&meta_len.to_be_bytes());
    frame.extend_from_slice(&meta);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Encodes an XUDP `Keep` frame carrying `payload`.
fn encode_keep_frame(session_id: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "an XUDP datagram cannot exceed 65535 bytes",
        )
    })?;
    let mut frame = Vec::with_capacity(2 + 4 + 2 + payload.len());
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&session_id.to_be_bytes());
    frame.push(STATUS_KEEP);
    frame.push(OPTION_DATA);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

impl DatagramTransport for XudpDatagramSession {
    fn max_datagram_size(&self) -> usize {
        MAX_XUDP_DATAGRAM_SIZE
    }

    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>>
    {
        Box::pin(async move {
            if payload.len() > MAX_XUDP_DATAGRAM_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "XUDP datagram exceeds session limit",
                ));
            }
            let mut writer = self.writer.lock().await;
            let frame = if !writer.opened {
                encode_new_frame(
                    SESSION_ID,
                    &writer.address,
                    writer.port,
                    writer.global_id,
                    payload,
                )?
            } else {
                encode_keep_frame(SESSION_ID, payload)?
            };
            writer.write.write_all(&frame).await?;
            writer.write.flush().await?;
            writer.opened = true;
            Ok(payload.len())
        })
    }

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize, io::Error>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            if reader.closed {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XUDP session closed by peer",
                ));
            }
            loop {
                let mut meta_len_bytes = [0u8; 2];
                reader.read.read_exact(&mut meta_len_bytes).await?;
                let meta_len = u16::from_be_bytes(meta_len_bytes) as usize;
                // Bound metadata before allocation. A domain occupies at most 256 bytes
                // including its length, in addition to the fixed fields and global ID.
                if !(4..=272).contains(&meta_len) {
                    reader.closed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid XUDP metadata length",
                    ));
                }
                let mut metadata = [0; 272];
                let meta = &mut metadata[..meta_len];
                reader.read.read_exact(meta).await?;
                let status = meta[2];
                let option = meta[3];
                let has_data = option & OPTION_DATA != 0;
                if !matches!(
                    status,
                    STATUS_NEW | STATUS_KEEP | STATUS_END | STATUS_KEEP_ALIVE
                ) || (status != STATUS_KEEP_ALIVE && meta[..2] != SESSION_ID.to_be_bytes())
                    || (status == STATUS_KEEP_ALIVE && has_data)
                    || option & !(OPTION_DATA | OPTION_ERROR) != 0
                {
                    reader.closed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected XUDP session, status or options",
                    ));
                }
                if option & OPTION_ERROR != 0 {
                    reader.closed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "XUDP peer signalled session error",
                    ));
                }
                reader.closed = status == STATUS_END;

                if has_data {
                    let mut data_len_bytes = [0u8; 2];
                    reader.read.read_exact(&mut data_len_bytes).await?;
                    let data_len = u16::from_be_bytes(data_len_bytes) as usize;
                    if data_len <= buffer.len().min(MAX_XUDP_DATAGRAM_SIZE) {
                        reader.read.read_exact(&mut buffer[..data_len]).await?;
                        return Ok(data_len);
                    }
                    // Drain the oversized payload so the mux stream stays framed.
                    let mut remaining = data_len;
                    let mut discard = [0; 1024];
                    while remaining > 0 {
                        let n = remaining.min(discard.len());
                        reader.read.read_exact(&mut discard[..n]).await?;
                        remaining -= n;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XUDP datagram exceeds receive limit",
                    ));
                }

                if status == STATUS_END {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "XUDP session closed by peer",
                    ));
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_send_writes_new_with_global_id_and_second_writes_keep() {
        let (client, mut server) = tokio::io::duplex(4096);
        let global_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let session = XudpDatagramSession::with_global_id(
            Box::new(client),
            Address::V4([8, 8, 8, 8]),
            53,
            global_id,
        );

        assert_eq!(session.send(b"hello").await.expect("first send"), 5);
        assert_eq!(session.send(b"world!").await.expect("second send"), 6);

        // Verify exact New frame wire layout.
        let mut len_buf = [0u8; 2];
        server.read_exact(&mut len_buf).await.expect("meta len");
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        // id(2) + status(1) + opt(1) + net(1) + port(2) + atyp(1) + ipv4(4) + global_id(8) = 20
        assert_eq!(meta_len, 20);
        let mut meta = vec![0u8; meta_len];
        server.read_exact(&mut meta).await.expect("meta");
        assert_eq!(&meta[0..2], &SESSION_ID.to_be_bytes());
        assert_eq!(meta[2], STATUS_NEW);
        assert_eq!(meta[3], OPTION_DATA);
        assert_eq!(meta[4], NETWORK_UDP);
        assert_eq!(&meta[5..7], &53u16.to_be_bytes());
        assert_eq!(meta[7], 1); // ATYP_IPV4
        assert_eq!(&meta[8..12], &[8, 8, 8, 8]);
        assert_eq!(&meta[12..20], &global_id);

        server.read_exact(&mut len_buf).await.expect("data len");
        assert_eq!(u16::from_be_bytes(len_buf), 5);
        let mut data = [0u8; 5];
        server.read_exact(&mut data).await.expect("data");
        assert_eq!(&data, b"hello");

        // Verify exact Keep frame wire layout.
        server
            .read_exact(&mut len_buf)
            .await
            .expect("keep meta len");
        assert_eq!(u16::from_be_bytes(len_buf), 4);
        let mut keep_meta = [0u8; 4];
        server.read_exact(&mut keep_meta).await.expect("keep meta");
        assert_eq!(&keep_meta[0..2], &SESSION_ID.to_be_bytes());
        assert_eq!(keep_meta[2], STATUS_KEEP);
        assert_eq!(keep_meta[3], OPTION_DATA);

        server
            .read_exact(&mut len_buf)
            .await
            .expect("keep data len");
        assert_eq!(u16::from_be_bytes(len_buf), 6);
        let mut data2 = [0u8; 6];
        server.read_exact(&mut data2).await.expect("data2");
        assert_eq!(&data2, b"world!");
    }

    #[tokio::test]
    async fn recv_skips_keepalive_delivers_data_and_reports_end_as_eof() {
        let (client, mut server) = tokio::io::duplex(4096);
        let session = XudpDatagramSession::with_global_id(
            Box::new(client),
            Address::V4([1, 1, 1, 1]),
            53,
            [0; 8],
        );

        // Send a KeepAlive (no data), then a Keep with payload, then an End.
        let mut wire = Vec::new();
        // KeepAlive
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[0x00, 0x01, STATUS_KEEP_ALIVE, 0x00]);
        // Keep + OptionData + extra address metadata (simulated UDP source metadata)
        wire.extend_from_slice(&12u16.to_be_bytes());
        wire.extend_from_slice(&[0x00, 0x01, STATUS_KEEP, OPTION_DATA]);
        wire.extend_from_slice(&[NETWORK_UDP, 0x00, 0x35, 1, 1, 1, 1, 1]);
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(b"pong");
        // End (no data)
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[0x00, 0x01, STATUS_END, 0x00]);

        server.write_all(&wire).await.expect("write");
        server.flush().await.expect("flush");

        let mut buf = [0u8; 64];
        let n = session.recv(&mut buf).await.expect("recv data");
        assert_eq!(&buf[..n], b"pong");

        let err = session.recv(&mut buf).await.expect_err("end must be EOF");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn recv_delivers_final_data_on_end_then_eof_and_handles_option_error() {
        // Case 1: `STATUS_END | OPTION_DATA` delivers its payload, then immediately EOFs
        // without blocking on the underlying stream.
        let (client, mut server) = tokio::io::duplex(4096);
        let session = XudpDatagramSession::with_global_id(
            Box::new(client),
            Address::V4([1, 1, 1, 1]),
            53,
            [1; 8],
        );
        let mut wire = Vec::new();
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[0x00, 0x01, STATUS_END, OPTION_DATA]);
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(b"last");
        server.write_all(&wire).await.expect("write");
        server.flush().await.expect("flush");

        let mut buf = [0u8; 64];
        let n = session.recv(&mut buf).await.expect("final payload");
        assert_eq!(&buf[..n], b"last");
        let err = session
            .recv(&mut buf)
            .await
            .expect_err("subsequent recv must immediately EOF");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Case 2: `STATUS_KEEP | OPTION_ERROR` without data must return ConnectionReset,
        // not loop forever.
        let (client2, mut server2) = tokio::io::duplex(4096);
        let session2 = XudpDatagramSession::with_global_id(
            Box::new(client2),
            Address::V4([1, 1, 1, 1]),
            53,
            [2; 8],
        );
        let mut err_frame = Vec::new();
        err_frame.extend_from_slice(&4u16.to_be_bytes());
        err_frame.extend_from_slice(&[0x00, 0x01, STATUS_KEEP, OPTION_ERROR]);
        server2.write_all(&err_frame).await.expect("write");
        server2.flush().await.expect("flush");

        let err2 = session2
            .recv(&mut buf)
            .await
            .expect_err("OPTION_ERROR must terminate session");
        assert_eq!(err2.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn malformed_data_frames_never_reach_the_client() {
        // A payload must not bypass session, status or error checks.
        for (id, status, flags, expected) in [
            (2, STATUS_KEEP, OPTION_DATA, io::ErrorKind::InvalidData),
            (1, 0xff, OPTION_DATA, io::ErrorKind::InvalidData),
            (
                1,
                STATUS_END,
                OPTION_DATA | OPTION_ERROR,
                io::ErrorKind::ConnectionReset,
            ),
        ] {
            let (client, mut server) = tokio::io::duplex(64);
            let session = XudpDatagramSession::with_global_id(
                Box::new(client),
                Address::V4([1; 4]),
                53,
                [1; 8],
            );
            server
                .write_all(&[0, 4, 0, id, status, flags, 0, 1, 42])
                .await
                .unwrap();
            drop(server);
            assert_eq!(
                session.recv(&mut [0; 1]).await.unwrap_err().kind(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn oversized_datagrams_leave_the_next_frame_intact() {
        let (client, mut server) = tokio::io::duplex(64);
        let session =
            XudpDatagramSession::with_global_id(Box::new(client), Address::V4([1; 4]), 53, [1; 8]);
        assert_eq!(
            session
                .send(&vec![0; MAX_XUDP_DATAGRAM_SIZE + 1])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        session.send(b"x").await.unwrap();
        let mut header = [0; 5];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header[4], STATUS_NEW);
        server
            .write_all(&[0, 4, 0, 1, 2, 1, 0, 2, 42, 43, 0, 4, 0, 1, 2, 1, 0, 1, 44])
            .await
            .unwrap();
        drop(server);
        let mut buf = [0; 1];
        assert_eq!(
            session.recv(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(session.recv(&mut buf).await.unwrap(), 1);
        assert_eq!(buf, [44]);
    }
}
