// SPDX-License-Identifier: AGPL-3.0-only

//! Local reference server shared by the protocol suites.
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::common::Scratch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) fn xray() -> Option<PathBuf> {
    reference_binary("XRAY_BIN", "xray")
}

pub(super) fn reference_binary(variable: &str, name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(variable) {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "{variable} does not name a file: {}",
            path.display()
        );
        return Some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// The certificate a TLS inbound presents, generated once per run.
///
/// Self-signed and thrown away: the node's identity is not what this test is about, and every
/// dial below sets `allow-insecure` so the chain is irrelevant.
pub(super) fn certificate(dir: &Scratch) -> (String, String) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=lab.example.com",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => {}
        _ => panic!(
            "this test needs `openssl` on PATH to mint the fixture's certificate; without it the \
             TLS rows cannot be exercised at all"
        ),
    }
    (
        cert.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
    )
}

/// Starts a local UDP echo server and returns its bound address.
pub(super) async fn udp_echo_server() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp echo");
    let address = socket.local_addr().expect("local addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    address
}

/// A local TCP echo server, so a successful round trip proves the whole stack.
pub(super) async fn echo_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let address = listener.local_addr().expect("has an address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

pub(super) struct Xray {
    child: Child,
    files: Scratch,
}

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Xray {
    pub(super) fn log(&self) -> PathBuf {
        self.files.join("xray.log")
    }

    pub(super) fn start(binary: &Path, files: Scratch, config: &str, ports: &[u16]) -> Self {
        let path = files.write_private("config.json", config);
        let log = std::fs::File::create(files.join("xray.log")).expect("create log");
        let child = Command::new(binary)
            .args(["run", "-c"])
            .arg(path)
            .stdout(log.try_clone().expect("share log"))
            .stderr(log)
            .spawn()
            .expect("spawn xray");
        let mut fixture = Self { child, files };
        let deadline = Instant::now() + Duration::from_secs(10);
        for &port in ports {
            while TcpStream::connect(("127.0.0.1", port)).is_err() {
                let exited = fixture.child.try_wait().expect("check xray");
                assert!(
                    exited.is_none() && Instant::now() < deadline,
                    "xray failed to listen on {port} ({exited:?}): {}",
                    std::fs::read_to_string(fixture.log()).expect("read log")
                );
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        fixture
    }
}
