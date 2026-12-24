// SPDX-License-Identifier: AGPL-3.0-only

//! The layer matrix, verified against a local `xray` inbound (ADR-0028).
//!
//! # Why this test is the point of ADR-0028
//!
//! Before the refactor there was exactly one reachable combination — `vless` + REALITY
//! (+ Vision, optionally) — because `RealityConnector::from_link` was the only constructor of a
//! VLESS session. Every row below that is not that one was **not expressible**, so nothing
//! could test it. The rows this test adds are the ones the ADR unlocked:
//!
//! | security | transport | flow | before | now |
//! | --- | --- | --- | --- | --- |
//! | `none` | `tcp` | none | unreachable | tested |
//! | `tls` | `tcp` | none | unreachable | tested |
//! | `tls` | `tcp` | vision | unreachable | tested |
//! | `tls` | `ws` | none | unreachable | tested |
//! | `tls` | `ws` | vision | unreachable | tested |
//! | `reality` | `tcp` | none | **tested** | tested |
//! | `reality` | `tcp` | vision | **tested** | tested |
//!
//! # The fixture
//!
//! One `xray` process, one config, five inbounds: plaintext VLESS, VLESS+TLS, VLESS+TLS+Vision,
//! and VLESS+TLS+WebSocket (with and without Vision). Each inbound's user points at a local TCP
//! echo server this test runs, so a successful round trip proves the whole stack rather than the
//! handshake alone.
//!
//! Vision needs a *record layer* to splice, so it is only configured on the TLS and REALITY
//! inbounds — the same restriction the reference enforces (`inbound.go`: "XTLS only supports TLS
//! and REALITY directly for now").
//!
//! # When `xray` is absent
//!
//! The test skips **with a reason** (ADR-0007: a skip that states why is a fact; a pass that
//! proved nothing is a lie). `XRAY_BIN` first, so a developer can point at `../Xray-core/xray`.

use super::protocol_fixture::{Xray, certificate, echo_server, udp_echo_server, xray};
use crate::common::{Scratch, unused_port as free_port};
use daer_proxy_protocols::{DialerOptions, ProxyDialer};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UUID: &str = "df4af3d0-030e-4062-baa6-eb9dd45298ef";

/// The `xray` config that carries every combination this test exercises.
///
/// One inbound per row, all pointing at `echo`, so the round trip is the assertion.
#[allow(clippy::too_many_arguments)]
fn config(
    udp_redirect: SocketAddr,
    cert: &str,
    key: &str,
    plaintext: u16,
    tls: u16,
    tls_vision: u16,
    ws: u16,
    ws_vision: u16,
) -> String {
    let client = format!(
        r#"{{
  "id": "{UUID}",
  "flow": "xtls-rprx-vision",
  "level": 0
}}"#
    );
    let client_no_flow = format!(
        r#"{{
  "id": "{UUID}",
  "level": 0
}}"#
    );
    format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [
    {{
      "tag": "plaintext",
      "listen": "127.0.0.1",
      "port": {plaintext},
      "protocol": "vless",
      "settings": {{ "clients": [{client_no_flow}], "decryption": "none" }},
      "streamSettings": {{ "network": "tcp", "security": "none" }}
    }},
    {{
      "tag": "tls",
      "listen": "127.0.0.1",
      "port": {tls},
      "protocol": "vless",
      "settings": {{ "clients": [{client_no_flow}], "decryption": "none" }},
      "streamSettings": {{
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {{ "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}] }}
      }}
    }},
    {{
      "tag": "tls-vision",
      "listen": "127.0.0.1",
      "port": {tls_vision},
      "protocol": "vless",
      "settings": {{ "clients": [{client}], "decryption": "none" }},
      "streamSettings": {{
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {{ "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}] }}
      }}
    }},
    {{
      "tag": "ws",
      "listen": "127.0.0.1",
      "port": {ws},
      "protocol": "vless",
      "settings": {{ "clients": [{client_no_flow}], "decryption": "none" }},
      "streamSettings": {{
        "network": "ws",
        "security": "tls",
        "tlsSettings": {{ "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
        "wsSettings": {{ "path": "/ray" }}
      }}
    }},
    {{
      "tag": "ws-vision",
      "listen": "127.0.0.1",
      "port": {ws_vision},
      "protocol": "vless",
      "settings": {{ "clients": [{client}], "decryption": "none" }},
      "streamSettings": {{
        "network": "ws",
        "security": "tls",
        "tlsSettings": {{ "certificates": [{{ "certificateFile": "{cert}", "keyFile": "{key}" }}] }},
        "wsSettings": {{ "path": "/ray" }}
      }}
    }}
  ],
  "routing": {{ "rules": [
    {{ "type": "field", "network": "udp", "port": "443", "outboundTag": "udp443" }}
  ] }},
  "outbounds": [
    {{ "tag": "freedom", "protocol": "freedom", "settings": {{ "finalRules": [{{ "action": "allow" }}] }} }},
    {{ "tag": "udp443", "protocol": "freedom", "settings": {{
      "redirect": "{udp_redirect}", "finalRules": [{{ "action": "allow" }}]
    }} }}
  ]
}}"#
    )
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

    let payload = b"the layer matrix speaks";
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|error| panic!("{label}: write failed: {error}"));
    stream
        .flush()
        .await
        .unwrap_or_else(|error| panic!("{label}: flush failed: {error}"));

    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("{label}: no echo within 5s"))
        .unwrap_or_else(|error| panic!("{label}: read failed: {error}"));
    assert_eq!(&echoed, payload, "{label}: the echo must match");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_layer_combination_carries_a_round_trip() {
    let Some(xray) = xray() else {
        eprintln!(
            "skipped: every_layer_combination_carries_a_round_trip: no `xray` binary on PATH and \
             XRAY_BIN unset. This is the test that proves the layer matrix works, so a green run \
             without it proves nothing about the wire."
        );
        return;
    };

    let echo = echo_server().await;
    let files = Scratch::new("matrix");
    let (cert, key) = certificate(&files);
    let plaintext = free_port();
    let tls = free_port();
    let tls_vision = free_port();
    let ws = free_port();
    let ws_vision = free_port();

    let fixture = Xray::start(
        &xray,
        files,
        &config(echo, &cert, &key, plaintext, tls, tls_vision, ws, ws_vision),
        &[plaintext, tls, tls_vision, ws, ws_vision],
    );

    let authority = format!("{echo}");

    // ── 1. vless over plaintext ─────────────────────────────────────────────
    // Unreachable before ADR-0028: the only VLESS constructor required `security=reality`.
    assert_round_trip(
        &format!("vless://{UUID}@127.0.0.1:{plaintext}?encryption=none&security=none&type=tcp"),
        &authority,
        "vless/none/tcp",
    )
    .await;

    // ── 2. vless over TLS ───────────────────────────────────────────────────
    assert_round_trip(
        &format!(
            "vless://{UUID}@127.0.0.1:{tls}?encryption=none&security=tls&sni=lab.example.com\
             &allowInsecure=1&type=tcp"
        ),
        &authority,
        "vless/tls/tcp",
    )
    .await;

    // ── 3. vless over TLS with Vision ───────────────────────────────────────
    // The flow used to be reachable only through REALITY; this is the row the refactor unlocked.
    assert_round_trip(
        &format!(
            "vless://{UUID}@127.0.0.1:{tls_vision}?encryption=none&security=tls\
             &sni=lab.example.com&allowInsecure=1&type=tcp&flow=xtls-rprx-vision"
        ),
        &authority,
        "vless/tls/tcp/vision",
    )
    .await;

    // ── 4. vless over TLS over WebSocket ────────────────────────────────────
    // `type=ws` was a load error before; the transport layer is now its own axis.
    assert_round_trip(
        &format!(
            "vless://{UUID}@127.0.0.1:{ws}?encryption=none&security=tls&sni=lab.example.com\
             &allowInsecure=1&type=ws&path=%2Fray&host=lab.example.com"
        ),
        &authority,
        "vless/tls/ws",
    )
    .await;

    // ── 5. vless over TLS over WebSocket with Vision is REFUSED ─────────────
    // Not a gap in daer: the reference refuses it on *both* ends. Xray's inbound checks the outer
    // connection with a type assertion — `*tls.Conn` or `*reality.UConn` — and a `ws`-wrapped
    // connection is neither, so it answers "XTLS only supports TLS and REALITY directly for now".
    // Vision splices the record layer, and a transport between the two puts something in the way.
    //
    // The fixture *does* configure this inbound, which is the point: the refusal has to be daer's
    // own load-time error, not a node rejecting a valid-looking session.
    let _ = ws_vision;
    let error = ProxyDialer::from_link(
        &format!(
            "vless://{UUID}@127.0.0.1:{ws_vision}?encryption=none&security=tls\
             &sni=lab.example.com&allowInsecure=1&type=ws&path=%2Fray\
             &flow=xtls-rprx-vision"
        ),
        DialerOptions::new(None, Duration::from_secs(5)),
    )
    .expect_err("vision over ws must be refused at load");
    let message = error.to_string();
    assert!(message.contains("xtls-rprx-vision"), "{message}");
    assert!(
        message.contains("directly under the protocol")
            || message.contains("wraps the record layer"),
        "the refusal must say why: {message}"
    );

    drop(fixture);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_security_layer_the_node_does_not_have_fails_rather_than_silently_succeeding() {
    // The falsifier for the matrix above: if every row passed regardless of the inbound, the
    // matrix would prove nothing. This dials the *plaintext* inbound with `security=tls`, which
    // must fail — a plaintext VLESS listener answers a TLS ClientHello with a VLESS rejection.
    let Some(xray) = xray() else {
        eprintln!("skipped: a_security_layer_the_node_does_not_have_fails: no `xray` binary.");
        return;
    };
    let echo = echo_server().await;
    let files = Scratch::new("matrix");
    let (cert, key) = certificate(&files);
    let plaintext = free_port();
    let tls = free_port();
    let tls_vision = free_port();
    let ws = free_port();
    let ws_vision = free_port();
    let _fixture = Xray::start(
        &xray,
        files,
        &config(echo, &cert, &key, plaintext, tls, tls_vision, ws, ws_vision),
        &[plaintext, tls, tls_vision, ws, ws_vision],
    );

    let options = DialerOptions::new(None, Duration::from_secs(3));
    let link = format!(
        "vless://{UUID}@127.0.0.1:{plaintext}?encryption=none&security=tls&sni=lab.example.com\
         &allowInsecure=1&type=tcp"
    );
    let dialer = ProxyDialer::from_link(&link, options).expect("the link is well formed");
    let error = match dialer.connect(&format!("{echo}")).await {
        Ok(_) => panic!("a plaintext listener must not complete a TLS handshake"),
        Err(error) => error,
    };
    let message = error.to_string().to_lowercase();
    assert!(
        message.contains("handshake") || message.contains("tls") || message.contains("time"),
        "the failure must name the handshake: {error}"
    );

    // The control: the same node over `security=none` does work, so the failure above is the
    // security layer and not the node.
    let link =
        format!("vless://{UUID}@127.0.0.1:{plaintext}?encryption=none&security=none&type=tcp");
    assert_round_trip(&link, &format!("{echo}"), "control vless/none/tcp").await;
}

// Poll recv first, like the relay's reply pump. A shared stream mutex would stall
// the first send until timeout, even though sequential send/recv would pass.
async fn assert_udp_echo(session: &dyn netune::DatagramTransport, payload: &[u8]) {
    let mut buf = [0; 256];
    let (received, sent) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(biased; session.recv(&mut buf), session.send(payload))
    })
    .await
    .expect("concurrent UDP send and receive must complete");
    assert_eq!(sent.expect("send"), payload.len());
    assert_eq!(&buf[..received.expect("receive")], payload);
}

#[tokio::test(flavor = "multi_thread")]
async fn vision_carries_udp_over_xudp_and_refuses_udp443_by_policy() {
    let Some(xray) = xray() else {
        eprintln!(
            "skipped: vision_carries_udp_over_xudp_and_refuses_udp443_by_policy: no `xray` binary."
        );
        return;
    };

    let udp_echo = udp_echo_server().await;
    let files = Scratch::new("matrix");
    let (cert, key) = certificate(&files);
    let plaintext = free_port();
    let tls = free_port();
    let tls_vision = free_port();
    let ws = free_port();
    let ws_vision = free_port();
    let _fixture = Xray::start(
        &xray,
        files,
        &config(
            udp_echo, &cert, &key, plaintext, tls, tls_vision, ws, ws_vision,
        ),
        &[plaintext, tls, tls_vision, ws, ws_vision],
    );

    let options = DialerOptions::new(None, Duration::from_secs(5));
    let link = format!(
        "vless://{UUID}@127.0.0.1:{tls_vision}?encryption=none&security=tls\
         &sni=lab.example.com&allowInsecure=1&type=tcp&flow=xtls-rprx-vision"
    );
    let dialer = ProxyDialer::from_link(&link, options.clone()).expect("vision link parses");

    use daer_primitives::net::DatagramAdmission;
    assert!(matches!(
        dialer.datagram_connector_for(443),
        DatagramAdmission::Denied
    ));
    let recorder = netune_trace::TraceCollector::disabled();
    let direct_err = dialer
        .datagram_connector()
        .expect("VLESS has datagram connector")
        .connect("127.0.0.1:443", &recorder)
        .await
        .expect_err("direct connect to UDP/443 under plain Vision must also be refused");
    assert!(
        direct_err.to_string().contains("UDP/443"),
        "expected UDP/443 policy refusal, got: {direct_err}"
    );

    // Non-443 UDP travels over XUDP (`Command::Mux` + `mux.cool`) through real Xray.
    let DatagramAdmission::Forward(connector) = dialer.datagram_connector_for(udp_echo.port())
    else {
        panic!("Vision must carry non-443 UDP");
    };
    let established = connector
        .connect(&udp_echo.to_string(), &recorder)
        .await
        .expect("XUDP session opens against real xray");

    // Send two datagrams to exercise both `New` (with GlobalID) and `Keep` frames.
    for payload in [b"xudp-first-frame".as_slice(), b"xudp-second-keep"] {
        assert_udp_echo(established.datagrams.as_ref(), payload).await;
    }

    // `xtls-rprx-vision-udp443` opts out of the UDP/443 policy refusal and carries UDP
    // over XUDP as well.
    let vision_udp443_link = format!(
        "vless://{UUID}@127.0.0.1:{tls_vision}?encryption=none&security=tls\
         &sni=lab.example.com&allowInsecure=1&type=tcp&flow=xtls-rprx-vision-udp443"
    );
    let vision_udp443 = ProxyDialer::from_link(&vision_udp443_link, options.clone())
        .expect("vision-udp443 link parses");
    // Only a UDP/443 destination matches the fixture's redirect to the ephemeral echo port.
    let DatagramAdmission::Forward(connector) = vision_udp443.datagram_connector_for(443) else {
        panic!("Vision UDP443 must carry UDP/443");
    };
    let udp443_established = connector
        .connect("127.0.0.1:443", &recorder)
        .await
        .expect("vision-udp443 XUDP session opens against real xray");
    assert_udp_echo(udp443_established.datagrams.as_ref(), b"vision-udp443-xudp").await;

    // Control: `flow = "none"` carries classic VLESS `Command::Udp` with lazy response header.
    let plain_tls_link = format!(
        "vless://{UUID}@127.0.0.1:{tls}?encryption=none&security=tls\
         &sni=lab.example.com&allowInsecure=1&type=tcp"
    );
    let plain_tls =
        ProxyDialer::from_link(&plain_tls_link, options).expect("plain tls link parses");
    let DatagramAdmission::Forward(connector) = plain_tls.datagram_connector_for(udp_echo.port())
    else {
        panic!("classic VLESS must carry UDP");
    };
    let plain_established = connector
        .connect(&udp_echo.to_string(), &recorder)
        .await
        .expect("classic VLESS UDP session opens against real xray");
    for payload in [b"vless-udp-1".as_slice(), b"vless-udp-2"] {
        assert_udp_echo(plain_established.datagrams.as_ref(), payload).await;
    }
}
