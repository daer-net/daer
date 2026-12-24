// SPDX-License-Identifier: AGPL-3.0-only

//! Hysteria 2 interop against a **local** reference server this test starts (ADR-0029).
//!
//! # Why a local server and not a public node
//!
//! The defects ADR-0029 fixed were invisible from the outside: `obfs` parsed and never applied,
//! `session_id` a constant, fragmentation absent. A test against a public node cannot attribute
//! any of those — a timeout looks the same for a wrong password, a dropped obfuscated packet and a
//! missing fragment. A server this test controls can be configured *with* Salamander, and then the
//! only way to get an echo back is to obfuscate correctly.
//!
//! # The rows
//!
//! | obfs | congestion | what it proves |
//! | --- | --- | --- |
//! | none | `bbr` (netune default) | the QUIC + H3 auth path, `0x401` TCP framing |
//! | salamander | `bbr` | the obfuscation layer is on the datagram path |
//! | none | `brutal` | Brutal's window is accepted by a sizing-aware server |
//! | none, UDP | `bbr` | UDP negotiation and datagram round trip |
//!
//! # When `hysteria` is absent
//!
//! Skips **with a reason** (ADR-0007). `HYSTERIA_BIN` first, so a developer can point at a
//! checkout build (`../hysteria/app/hysteria`).

use super::protocol_fixture::{certificate, echo_server, reference_binary, udp_echo_server};
use crate::common::Scratch;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use daer_proxy_protocols::{DialerOptions, ProxyDialer};
use netune_trace::TraceCollector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A running `hysteria` fixture.
struct Hysteria {
    child: Child,
    files: Scratch,
}

impl Drop for Hysteria {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(
    hysteria: &std::path::Path,
    obfs: Option<&str>,
    bandwidth_mbps: Option<(u64, u64)>,
) -> (Hysteria, u16) {
    let files = Scratch::new("hy2");
    let (cert, key) = certificate(&files);
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("free UDP port")
        .local_addr()
        .unwrap()
        .port();
    let mut config = format!(
        "listen: 127.0.0.1:{port}\n\
         tls:\n\
         \x20 cert: {cert}\n\
         \x20 key: {key}\n\
         auth:\n\
         \x20 type: password\n\
         \x20 password: lab-password\n",
    );
    if let Some(obfs) = obfs {
        config.push_str(&format!(
            "obfs:\n  type: salamander\n  salamander:\n    password: {obfs}\n"
        ));
    }
    if let Some((up, down)) = bandwidth_mbps {
        config.push_str(&format!(
            "bandwidth:\n  up: {up} mbps\n  down: {down} mbps\n"
        ));
    }
    config.push_str("udp:\n  enabled: true\n");

    let path = files.write_private("server.yaml", config);
    let log = std::fs::File::create(files.join("server.log")).expect("log file");
    let child = Command::new(hysteria)
        .args(["server", "-c"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("spawns hysteria");
    let mut fixture = Hysteria { child, files };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let sockets = Command::new("ss")
            .args(["-Hlunp", &format!("sport = :{port}")])
            .output()
            .expect("ss from iproute2");
        assert!(sockets.status.success(), "ss failed: {sockets:?}");
        if String::from_utf8_lossy(&sockets.stdout)
            .contains(&format!("pid={},", fixture.child.id()))
        {
            return (fixture, port);
        }
        let exited = fixture.child.try_wait().expect("check hysteria");
        assert!(
            exited.is_none() && Instant::now() < deadline,
            "hysteria failed to bind UDP {port} ({exited:?}): {}",
            std::fs::read_to_string(fixture.files.join("server.log")).expect("server log")
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Dials `authority` through `link` and asserts an echo round trip.
async fn assert_round_trip(link: &str, authority: &str, label: &str) {
    let options = DialerOptions::new(None, Duration::from_secs(10));
    let dialer = ProxyDialer::from_link(link, options)
        .unwrap_or_else(|error| panic!("{label}: the link must build a dialer: {error}"));
    let mut stream = dialer
        .connect(authority)
        .await
        .unwrap_or_else(|error| panic!("{label}: connect failed: {error}"))
        .stream;

    let payload = b"hysteria2 speaks over QUIC and HTTP/3";
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|error| panic!("{label}: write failed: {error}"));
    stream
        .flush()
        .await
        .unwrap_or_else(|error| panic!("{label}: flush failed: {error}"));

    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("{label}: no echo within 10s"))
        .unwrap_or_else(|error| panic!("{label}: read failed: {error}"));
    assert_eq!(&echoed, payload, "{label}: the echo must match");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hysteria2_session_carries_a_round_trip_without_obfuscation() {
    let Some(binary) = reference_binary("HYSTERIA_BIN", "hysteria") else {
        eprintln!("skipped: no hysteria binary");
        return;
    };
    let echo = echo_server().await;
    let (_fixture, port) = start(&binary, None, None);

    let link = format!("hysteria2://lab-password@127.0.0.1:{port}?sni=lab.example.com&insecure=1");
    assert_round_trip(&link, &format!("{echo}"), "hysteria2/no-obfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn salamander_reaches_the_wire_which_is_what_was_missing() {
    // The defect ADR-0029 exists for: with the layer absent, the QUIC Initial went out in the clear
    // and this server — configured with Salamander — dropped every packet. A timeout here means the
    // obfuscation is not on the datagram path; a success means it is.
    let Some(binary) = reference_binary("HYSTERIA_BIN", "hysteria") else {
        eprintln!("skipped: no hysteria binary");
        return;
    };
    let echo = echo_server().await;
    let (_fixture, port) = start(&binary, Some("cry_me_a_r1ver"), None);

    let link = format!(
        "hysteria2://lab-password@127.0.0.1:{port}?sni=lab.example.com&insecure=1\
         &obfs=salamander&obfs-password=cry_me_a_r1ver"
    );
    assert_round_trip(&link, &format!("{echo}"), "hysteria2/salamander").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn brutal_pins_a_window_and_the_server_accepts_it() {
    let Some(binary) = reference_binary("HYSTERIA_BIN", "hysteria") else {
        eprintln!("skipped: no hysteria binary");
        return;
    };
    let echo = echo_server().await;
    let (_fixture, port) = start(&binary, None, Some((100, 200)));

    let link = format!(
        "hysteria2://lab-password@127.0.0.1:{port}?sni=lab.example.com&insecure=1\
         &upmbps=100&downmbps=200&congestion=brutal"
    );
    assert_round_trip(&link, &format!("{echo}"), "hysteria2/brutal").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_udp_flow_carries_datagrams_both_ways() {
    // The datagram plane's own row. It exercises what ADR-0029 rebuilt: a per-flow `session_id`
    // (the constant `1` would collide across flows), the `[session][packet][frag][count][addr]`
    // header, and the server's `Hysteria-UDP` answer actually being honoured.
    let Some(binary) = reference_binary("HYSTERIA_BIN", "hysteria") else {
        eprintln!("skipped: no hysteria binary");
        return;
    };
    let echo = udp_echo_server().await;
    let (_fixture, port) = start(&binary, None, None);

    let link = format!("hysteria2://lab-password@127.0.0.1:{port}?sni=lab.example.com&insecure=1");
    let dialer = ProxyDialer::from_link(&link, DialerOptions::new(None, Duration::from_secs(10)))
        .expect("the link is well formed");
    let connector = dialer.datagram_connector().expect("hysteria2 carries UDP");
    let recorder = TraceCollector::start(16);
    let established = connector
        .connect(&format!("{echo}"), &recorder)
        .await
        .expect("the fixture enables udp");
    let session = established.datagrams;

    // Read B before A. A competing reader that consumes and discards A's
    // earlier reply will time out. A shared queue without IDs swaps the bytes.
    let other = connector
        .connect(&format!("{echo}"), &recorder)
        .await
        .unwrap()
        .datagrams;
    let first = [0x41; 2400];
    let second = b"second session";
    assert_eq!(session.send(&first).await.unwrap(), first.len());
    assert_eq!(other.send(second).await.unwrap(), second.len());
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut received = [0; 4096];
        let n = other.recv(&mut received).await.unwrap();
        assert_eq!(&received[..n], second);
        drop(other);
        let n = session.recv(&mut received).await.unwrap();
        assert_eq!(&received[..n], first.as_slice());
    })
    .await
    .expect("both sessions must receive their own reply");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_servers_own_answer_says_udp_is_available() {
    // `Hysteria-UDP: true` is read and kept now; before ADR-0029 it was discarded, and a datagram
    // flow failed later at the relay with nothing to attribute it to.
    let Some(binary) = reference_binary("HYSTERIA_BIN", "hysteria") else {
        eprintln!("skipped: no hysteria binary");
        return;
    };
    let echo = echo_server().await;
    let (_fixture, port) = start(&binary, None, None);

    let link = format!("hysteria2://lab-password@127.0.0.1:{port}?sni=lab.example.com&insecure=1");
    let dialer = ProxyDialer::from_link(&link, DialerOptions::new(None, Duration::from_secs(10)))
        .expect("the link is well formed");
    let ProxyDialer::Hysteria2(connector) = &dialer else {
        panic!("expected a hysteria2 connector");
    };
    // A datagram session is only created when the server said UDP is available; a refusal here is
    // the server's own answer, and the message names it.
    let datagrams = connector
        .connect_datagram(&format!("{echo}"), &TraceCollector::start(16))
        .await
        .expect("the fixture enables udp, so the answer must be true");
    drop(datagrams);
}
