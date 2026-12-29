// SPDX-License-Identifier: AGPL-3.0-only

//! Sniffing feeds routing: the name in the ClientHello decides the outbound.
//!
//! This is the exit criterion of the sniffer written as a test — a flow whose IP matches
//! nothing becomes routable by the domain the client actually asked for, and the bytes
//! still reach the origin byte-for-byte.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use daer_control::{Generations, RouterOptions};
use daer_dns::DnsSnooper;
use daer_relay::{Accepted, Ingress, RelayError, Supervisor, serve_ingress};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct PlainIngress {
    listener: TcpListener,
    destination: SocketAddr,
}

impl Ingress for PlainIngress {
    async fn accept(&self) -> Result<Accepted, RelayError> {
        let (stream, source) = self.listener.accept().await.map_err(RelayError::Accept)?;
        Ok(Accepted {
            stream,
            flow_id: daer_observe::FlowId::new(1),
            source,
            destination: self.destination,
        })
    }
}

fn client_hello_with_sni(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(name);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_body);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    let length = body.len();
    handshake.extend_from_slice(&[
        ((length >> 16) & 0xff) as u8,
        ((length >> 8) & 0xff) as u8,
        (length & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Records what the origin received, so the test can prove nothing was consumed.
async fn recording_origin() -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("binds");
    let address = listener.local_addr().expect("addr");
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accepts");
        let mut buffer = vec![0u8; 4096];
        let read = stream.read(&mut buffer).await.expect("reads");
        let _ = sender.send(buffer[..read].to_vec());
        // Keep the connection open so the relay does not end before the assertion.
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    (address, receiver)
}

async fn start(config: &str, destination: SocketAddr) -> (SocketAddr, Supervisor) {
    let config = daer_config::toml_config::load_str(config).expect("config loads");
    let generations = Generations::new(&config, &RouterOptions::default()).expect("builds");
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("binds");
    let address = probe.local_addr().expect("addr");
    drop(probe);

    let listener = TcpListener::bind(address).await.expect("rebinds");
    let supervisor = Supervisor::new();
    let ingress = PlainIngress {
        listener,
        destination,
    };
    let generation = generations.current();
    let loop_supervisor = supervisor.clone();
    tokio::spawn(async move {
        let _ = serve_ingress(
            &ingress,
            generation.router(),
            &loop_supervisor,
            std::future::pending(),
        )
        .await;
    });
    (address, supervisor)
}

#[tokio::test]
async fn a_domain_rule_routes_a_flow_that_matched_no_ip_rule() {
    let (origin, received) = recording_origin().await;
    // The IP-only rules cannot match this destination, so without sniffing the flow would
    // fall through to the fallback. The domain rule is what decides it.
    let config = r#"
[routing.sniff]
enabled = true
timeout = "200ms"

[routing]
default = "block"

[[routing.rule]]
name = "private-block"
match = "dip(10.0.0.0/8)"
action = "block"

[[routing.rule]]
name = "sniffed-direct"
match = "domain(sniffed.example)"
action = "direct"
"#;
    let (address, supervisor) = start(config, origin).await;

    let mut client = TcpStream::connect(address).await.expect("connects");
    let hello = client_hello_with_sni("www.sniffed.example");
    client.write_all(&hello).await.expect("writes");

    // The origin receives the ClientHello unchanged: sniffing peeked, never consumed.
    let payload = tokio::time::timeout(Duration::from_secs(5), received)
        .await
        .expect("the origin must be reached")
        .expect("the origin reported");
    assert_eq!(payload, hello, "peeking must not alter the stream");

    let stats = supervisor.metrics().snapshot();
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.failed, 0, "the domain rule won: {stats:?}");
}

#[tokio::test]
async fn without_a_matching_domain_the_fallback_applies() {
    let (origin, _received) = recording_origin().await;
    let config = r#"
[routing.sniff]
enabled = true
timeout = "200ms"

[routing]
default = "block"
[[routing.rule]]
name = "sniffed-direct"
match = "domain(sniffed.example)"
action = "direct"
"#;
    let (address, supervisor) = start(config, origin).await;

    let mut client = TcpStream::connect(address).await.expect("connects");
    // A name the rule does not match: the fallback blocks it.
    client
        .write_all(&client_hello_with_sni("elsewhere.example"))
        .await
        .expect("writes");

    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut sink)).await;
    let stats = supervisor.metrics().snapshot();
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.rejected, 1, "the fallback blocked it: {stats:?}");
    assert_eq!(
        stats.failed, 0,
        "policy block must not count as failed: {stats:?}"
    );
}

#[tokio::test]
async fn a_configuration_without_domain_rules_does_not_pay_for_sniffing() {
    let (origin, received) = recording_origin().await;
    let config = r#"
[routing]
default = "direct"
[[routing.rule]]
name = "https"
match = "dport(443)"
action = "direct"
"#;
    let (address, _supervisor) = start(config, origin).await;

    let mut client = TcpStream::connect(address).await.expect("connects");
    let hello = client_hello_with_sni("no-sniff.example");
    client.write_all(&hello).await.expect("writes");

    // Leading with a TLS record costs nothing: the flow is relayed immediately.
    let payload = tokio::time::timeout(Duration::from_secs(3), received)
        .await
        .expect("no sniff delay")
        .expect("the origin reported");
    assert_eq!(payload, hello);
}

/// Recording SOCKS5 server that captures the exact CONNECT destination (`ip:port` or
/// `domain:port`) requested on the wire and echoes the first relayed client bytes.
async fn recording_socks5_proxy() -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<(String, Vec<u8>)>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("socks5 binds");
    let addr = listener.local_addr().expect("socks5 addr");
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("socks5 accepts");
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.expect("greeting");
        let mut methods = vec![0u8; greeting[1] as usize];
        stream.read_exact(&mut methods).await.expect("methods");
        stream.write_all(&[5, 0]).await.expect("method reply");

        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await.expect("connect header");
        let target = match req[3] {
            1 => {
                let mut ip = [0u8; 4];
                stream.read_exact(&mut ip).await.expect("ipv4");
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).await.expect("port");
                format!("{}:{}", Ipv4Addr::from(ip), u16::from_be_bytes(port))
            }
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.expect("domain len");
                let mut host = vec![0u8; len[0] as usize];
                stream.read_exact(&mut host).await.expect("domain");
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).await.expect("port");
                format!(
                    "{}:{}",
                    String::from_utf8(host).expect("utf8 host"),
                    u16::from_be_bytes(port)
                )
            }
            other => panic!("unexpected SOCKS5 ATYP {other}"),
        };
        stream
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("connect reply");

        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.expect("relayed client bytes");
        let _ = sender.send((target, buf[..n].to_vec()));
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    (addr, receiver)
}

async fn start_with_options(
    config: &str,
    destination: SocketAddr,
    options: RouterOptions,
) -> (SocketAddr, Supervisor) {
    let config = daer_config::toml_config::load_str(config).expect("config loads");
    let generations = Generations::new(&config, &options).expect("builds");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("binds");
    let address = listener.local_addr().expect("addr");
    let supervisor = Supervisor::new();
    let ingress = PlainIngress {
        listener,
        destination,
    };
    let generation = generations.current();
    let loop_supervisor = supervisor.clone();
    tokio::spawn(async move {
        let _ = serve_ingress(
            &ingress,
            generation.router(),
            &loop_supervisor,
            std::future::pending(),
        )
        .await;
    });
    (address, supervisor)
}

#[tokio::test]
async fn uncorroborated_sniff_routes_by_sni_without_hijacking_proxy_destination() {
    // Falsifier: a regression that rewrites proxy authority from any sniffed SNI (such as a
    // REALITY decoy SNI or ECH outer SNI) sends `apple.com:443` instead of `45.76.47.177:443`.
    let target_ip: SocketAddr = "45.76.47.177:443".parse().unwrap();

    for (override_destination, expected_authority) in
        [(false, "45.76.47.177:443"), (true, "apple.com:443")]
    {
        let (socks_addr, captured) = recording_socks5_proxy().await;
        let override_line = if override_destination {
            "override-destination = true"
        } else {
            ""
        };
        let config = format!(
            r#"
[[node]]
name = "socks"
type = "socks5"
server = "127.0.0.1"
port = {}

[[election]]
name = "proxy"
type = "manual"
node = "socks"

[routing.sniff]
enabled = true
timeout = "200ms"
{override_line}

[routing]
default = "block"

[[routing.rule]]
name = "apple-proxy"
match = "domain(apple.com)"
action = "proxy"
"#,
            socks_addr.port()
        );
        let (ingress_addr, _supervisor) =
            start_with_options(&config, target_ip, RouterOptions::default()).await;

        let mut client = TcpStream::connect(ingress_addr).await.expect("connects");
        let hello = client_hello_with_sni("apple.com");
        client.write_all(&hello).await.expect("writes");

        let (authority, relayed) = tokio::time::timeout(Duration::from_secs(5), captured)
            .await
            .expect("proxy must receive connection")
            .expect("proxy captured request");
        assert_eq!(
            authority, expected_authority,
            "override-destination={override_destination}"
        );
        assert_eq!(relayed, hello, "peeking must preserve ClientHello bytes");
    }
}

#[tokio::test]
async fn dns_corroborated_sniff_disambiguates_proxy_destination_while_decoy_sni_does_not() {
    let shared_ip: SocketAddr = "154.31.153.29:443".parse().unwrap();
    let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    for (sni, expected_authority) in [
        ("node1.example", "node1.example:443"),
        ("decoy.example", "154.31.153.29:443"),
    ] {
        let snooper = Arc::new(DnsSnooper::default());
        snooper.record(client_ip, shared_ip.ip(), "node1.example", 60);
        snooper.record(client_ip, shared_ip.ip(), "node2.example", 60);
        let (socks_addr, captured) = recording_socks5_proxy().await;
        let config = format!(
            r#"
[[node]]
name = "socks"
type = "socks5"
server = "127.0.0.1"
port = {}

[[election]]
name = "proxy"
type = "manual"
node = "socks"

[routing.sniff]
enabled = true
timeout = "200ms"

[routing]
default = "block"

[[routing.rule]]
name = "matched"
match = "domain(node1.example, decoy.example)"
action = "proxy"
"#,
            socks_addr.port()
        );
        let (ingress_addr, _supervisor) = start_with_options(
            &config,
            shared_ip,
            RouterOptions::default().with_dns_snooper(Some(snooper)),
        )
        .await;

        let mut client = TcpStream::connect(ingress_addr).await.expect("connects");
        let hello = client_hello_with_sni(sni);
        client.write_all(&hello).await.expect("writes");

        let (authority, relayed) = tokio::time::timeout(Duration::from_secs(5), captured)
            .await
            .expect("proxy must receive connection")
            .expect("proxy captured request");
        assert_eq!(authority, expected_authority, "sni={sni}");
        assert_eq!(relayed, hello);
    }
}
