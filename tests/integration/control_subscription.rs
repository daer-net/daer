// SPDX-License-Identifier: AGPL-3.0-only

//! Subscription resolution against a real HTTP server.
//!
//! These drive the whole path: an HTTP server on a loopback port, the owned
//! `netune` client, base64 decoding, the cache, and the node pool that a group
//! finally selects from. Only the node *protocols* are real (an `ss://` link is
//! parsed by the production parser); no proxy connection is opened, because the
//! question here is "does a subscription become selectable nodes", not "does
//! shadowsocks work".

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use test_support::Scratch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One bounded response per load, no persistent server.
async fn serve_once(body: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("binds");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0_u8; 4096];
            let mut seen = 0;
            while seen < request.len() {
                let n = stream.read(&mut request[seen..]).await.expect("read");
                assert_ne!(n, 0);
                seen += n;
                if request[..seen].windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: total=4096; download=7\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).await.expect("head");
            stream.write_all(&body).await.expect("body");
        }).await.expect("local HTTP exchange");
    });
    address
}

fn base64(input: &[u8]) -> String {
    const PAD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = (u32::from(block[0]) << 16) | (u32::from(block[1]) << 8) | u32::from(block[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(PAD[((value >> (18 - index * 6)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn config(dir: &Scratch, address: SocketAddr, extra: &str) -> std::path::PathBuf {
    dir.write_private(
        "config.toml",
        format!(
            r#"schema = 6
[[subscription]]
name = "airport"
url = "http://{address}/sub"
persist = true
{extra}
"#
        ),
    )
}

async fn load(dir: &Scratch, address: SocketAddr) -> daer_control::Resolved {
    daer_control::load_resolved_with(&config(dir, address, ""), Duration::from_secs(5))
        .await
        .expect("load")
}

#[tokio::test]
async fn a_base64_subscription_becomes_a_node_pool() {
    let body = base64(
        b"ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#tokyo\n\
          ss://YWVzLTI1Ni1nY206cHc@5.6.7.8:8388#osaka\n\
          trojan://pw@node.example.com:443?sni=node.example.com#t1",
    );
    let address = serve_once(body.into_bytes()).await;
    let directory = Scratch::new("base64");

    let loaded = load(&directory, address).await;
    let resolution = loaded.subscriptions;
    let configuration = loaded.config;

    assert_eq!(resolution.len(), 1);
    assert_eq!(resolution[0].accepted, 3);
    assert_eq!(configuration.node.len(), 3);
    // The name is what `sub(...)` filters match on, so every node must carry one
    // derived from its subscription.
    for node in &configuration.node {
        let name = node.name.as_deref().expect("named");
        assert!(name.starts_with("@airport:"), "{name}");
    }
    // And every fetched link must be one the production parser accepts.
    for node in &configuration.node {
        daer_outbound::NodeDialer::from_node(
            node,
            daer_outbound::DialerOptions::new(None, Duration::from_secs(1)),
        )
        .expect("the fetched node is usable");
    }

    // The fetch was persisted, so the next start survives the endpoint going away.
    let cache = daer_outbound::subscription::Cache::new(
        daer_control::cache_directory(directory.path()),
        "airport",
    );
    assert_eq!(cache.read().expect("read").expect("present").links.len(), 3);
}

#[tokio::test]
async fn a_sip008_subscription_becomes_shadowsocks_nodes() {
    let body = r#"{"version":1,"servers":[
        {"id":"a","remarks":"Tokyo","server":"1.2.3.4","server_port":8388,
         "method":"aes-256-gcm","password":"pw"},
        {"id":"b","remarks":"Osaka","server":"5.6.7.8","server_port":8388,
         "method":"chacha20-ietf-poly1305","password":"pw"}
    ]}"#;
    let address = serve_once(body.as_bytes().to_vec()).await;
    let directory = Scratch::new("sip008");

    let loaded = load(&directory, address).await;
    let resolution = loaded.subscriptions;
    let configuration = loaded.config;

    assert_eq!(
        resolution[0].format,
        daer_outbound::subscription::Format::Sip008
    );
    assert_eq!(configuration.node.len(), 2);
    for node in &configuration.node {
        let property = daer_outbound::Property::from_node(node);
        assert_eq!(property.protocol, daer_outbound::Protocol::ShadowSocks);
    }
}

#[tokio::test]
async fn the_cache_survives_the_endpoint_dying() {
    let body = base64(b"ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#tokyo");
    let address = serve_once(body.into_bytes()).await;
    let directory = Scratch::new("survive");

    let loaded = load(&directory, address).await;
    let resolution = loaded.subscriptions;

    assert_eq!(resolution[0].accepted, 1);

    // Now the endpoint refuses: port 1 on loopback, no server.
    let loaded = load(&directory, "127.0.0.1:1".parse().unwrap()).await;
    let resolution = loaded.subscriptions;
    let second = loaded.config;

    assert_eq!(second.node.len(), 1, "the cache supplied the node");
    assert!(resolution[0].fallback.is_some());
    assert_eq!(
        resolution[0].format,
        daer_outbound::subscription::Format::Base64
    );
}

#[tokio::test]
async fn an_http_error_does_not_replace_a_good_cache() {
    // The failure that would silently break an operator's proxy at the next
    // restart: the endpoint returns an error page and the cache is clobbered.
    let directory = Scratch::new("error-page");
    let cache = daer_outbound::subscription::Cache::new(
        daer_control::cache_directory(directory.path()),
        "airport",
    );
    cache
        .write(&daer_outbound::subscription::Snapshot {
            metadata: Default::default(),
            format: daer_outbound::subscription::Format::Plain,
            rejected: 0,
            fetched_at: 1,
            links: vec!["ss://YWVzLTI1Ni1nY206cHc@9.9.9.9:8388#good".to_owned()],
        })
        .expect("writes");

    // A server that answers 200 with an HTML page: decode fails, so nothing is
    // persisted and the old cache must still be there.
    let address = serve_once(b"<html>subscription expired</html>".to_vec()).await;
    let loaded = load(&directory, address).await;
    let resolution = loaded.subscriptions;
    let configuration = loaded.config;

    assert_eq!(
        configuration.node.len(),
        1,
        "the cache still supplies a node"
    );
    assert!(resolution[0].fallback.is_some());
    assert_eq!(
        cache.read().expect("read").expect("present").links,
        ["ss://YWVzLTI1Ni1nY206cHc@9.9.9.9:8388#good"],
        "the undecodable body must not overwrite the cache"
    );
}

#[tokio::test]
async fn a_subscription_with_no_usable_node_is_not_a_silent_empty_group() {
    let dir = Scratch::new("unsupported");
    let bad = b"tuic://secret@example.com:443#name\nvless://uuid@example.com:443";
    let address = serve_once(bad.to_vec()).await;
    let error = daer_control::load_resolved(&config(&dir, address, ""))
        .await
        .expect_err("no usable link");
    assert!(error.to_string().contains("no supported"));
    assert!(!error.to_string().contains("secret"));
    let path = dir.join("persist.d/airport.sub");
    assert!(!path.exists());

    // A rejected slot must still reserve its canonical name during cache replay.
    let mixed = b"REMARKS=Test\ntuic://secret@example.com:443#name\nss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388?udp=0&tfo=1#name";
    let first = load(&dir, serve_once(mixed.to_vec()).await).await;
    assert_eq!(first.config.node.len(), 1);
    assert_eq!(first.config.node[0].label(), "@airport:name-2");
    assert!(first.warnings.iter().any(|w| w.contains("tfo")));
    assert_eq!(first.subscriptions[0].rejected, 1);
    let good = std::fs::read(&path).unwrap();
    let restored = load(&dir, serve_once(bad.to_vec()).await).await;
    let report = &restored.subscriptions[0];
    assert!(report.fallback.is_some());
    assert!(report.fetched_at > 0);
    assert_eq!(report.fetched_at, first.subscriptions[0].fetched_at);
    assert_eq!(report.metadata.remarks.as_deref(), Some("Test"));
    assert_eq!(
        report.metadata.user_info.as_ref().unwrap().total,
        Some(4096)
    );
    assert_eq!(restored.config.node, first.config.node);
    assert_eq!(std::fs::read(path).unwrap(), good);
}

#[tokio::test]
async fn a_valid_link_that_empties_a_routed_pool_cannot_replace_the_cache() {
    let dir = Scratch::new("pool");
    let policy = r#"
[[group]]
name = "pool"
filters = ["sub(airport) && protocol(ss) && !server('127.0.0.1') && udp(true)"]
[[election]]
name = "proxy"
group = "pool"
type = "min"
[routing]
default = "direct"
[[routing.rule]]
match = "dport(53)"
action = "proxy"
"#;
    for (link, valid) in [
        ("192.0.2.1:8388?udp=1", true),
        ("127.0.0.1:8388?udp=1", false),
        ("192.0.2.1:8388?udp=0", false),
    ] {
        let body = format!("ss://YWVzLTI1Ni1nY206cHc@{link}#node");
        let address = serve_once(body.into_bytes()).await;
        let result = daer_control::load_resolved(&config(&dir, address, policy)).await;
        if valid {
            result.expect("remote UDP node");
        } else {
            let error = result.expect_err("empty routed election");
            assert!(format!("{error:#}").contains("no selectable candidates"));
        }
        let snapshot = daer_outbound::subscription::Cache::new(dir.join("persist.d"), "airport")
            .read()
            .unwrap()
            .unwrap();
        assert!(snapshot.links[0].contains("192.0.2.1:8388?udp=1"));
    }
}

#[tokio::test]
async fn snapshot_respects_udp_opt_out_in_both_inspection_and_elections() {
    use daer_control::decide::{FlowProtocol, RouteOutcome};
    let dir = Scratch::new("snapshot");
    let path = config(
        &dir,
        "127.0.0.1:1".parse().unwrap(),
        r#"
[[group]]
name = "pool"
[[election]]
name = "proxy"
group = "pool"
type = "min"
[routing]
default = "proxy"
"#,
    );
    for (flag, outcome) in [
        ("0", RouteOutcome::UdpUnsupported),
        ("1", RouteOutcome::Forward),
    ] {
        let body = format!("ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388?udp={flag}#one");
        let decoded = daer_outbound::subscription::decode(body.as_bytes()).unwrap();
        daer_outbound::subscription::Cache::new(dir.join("persist.d"), "airport")
            .write(&daer_outbound::subscription::Snapshot::new(decoded))
            .unwrap();
        let resolved = daer_control::load_resolved(&path).await.unwrap();
        assert!(resolved.subscriptions[0].fallback.is_some());
        assert_eq!(resolved.candidate_indices("proxy").collect::<Vec<_>>(), [0]);
        let router = daer_control::Router::new(
            &resolved.config,
            daer_control::GenerationId::new(1),
            &daer_control::RouterOptions::default(),
        )
        .unwrap();
        let explain = |proto| {
            router.explain_flow(
                "192.0.2.2:2000".parse().unwrap(),
                "192.0.2.3:443".parse().unwrap(),
                None,
                proto,
            )
        };
        assert_eq!(explain(FlowProtocol::Tcp).outcome, RouteOutcome::Forward);
        let udp = explain(FlowProtocol::Udp);
        assert_eq!(udp.outcome, outcome);
        assert_eq!(udp.selected.unwrap().udp, flag == "1");
    }
    // A parseable URI in the retired line format must never be imported.
    dir.write_private("persist.d/airport.sub", "socks5://192.0.2.1:1080#old");
    let err = daer_control::load_resolved(&path).await.unwrap_err();
    assert!(format!("{err:#}").contains("invalid snapshot"));
}

#[tokio::test]
async fn an_unwritable_cache_reports_the_failure_without_losing_live_nodes() {
    let dir = Scratch::new("cache-error");
    dir.write_private("persist.d", "not a directory");
    let address = serve_once(b"socks5://192.0.2.1:1080#one".to_vec()).await;
    let loaded = load(&dir, address).await;
    assert_eq!(loaded.config.node.len(), 1);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("cannot create"))
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("persist.d")).unwrap(),
        "not a directory"
    );
}
