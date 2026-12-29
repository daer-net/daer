// SPDX-License-Identifier: AGPL-3.0-only

//! Client-side contract for the isolated dual-stack fixture in docs/dev/guides/testing.md.
//! An unrelated socket receiving an error or a retry receiving a second error falsifies attribution.
//! Run this same binary on the daemon host and in its LAN client namespace.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

#[test]
fn dual_stack_rejection_through_the_attached_daemon() {
    if std::env::var("DAER_NETNS_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: run cargo xtask e2e ingress in a privileged Linux environment");
        return;
    }
    // Embed the setup so the privileged test runs the exact fixture it was built with.
    // The child test below runs once per client, in each of the two daemon modes.
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            include_str!("../fixtures/udp_feedback.sh"),
            "udp_feedback",
        ])
        .arg(std::env::current_exe().unwrap())
        .status()
        .expect("start isolated UDP feedback fixture");
    assert!(
        status.success(),
        "isolated feedback matrix failed with {status}"
    );
}

fn client(destination: SocketAddr) -> UdpSocket {
    let local = if destination.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    socket.connect(destination).unwrap();
    socket
}

fn silent(socket: &UdpSocket) {
    assert!(matches!(
        socket.recv(&mut [0; 1]).unwrap_err().kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut
    ));
}

#[test]
#[ignore = "needs the isolated daer --udp-reject WAN/LAN fixture in docs/dev/guides/testing.md"]
fn feedback_reaches_only_the_originating_socket_once() {
    let expect = |socket: &UdpSocket| match std::env::var("DAER_FEEDBACK_EXPECT").as_deref() {
        Ok("on") => assert_eq!(
            socket.recv(&mut [0; 1]).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        ),
        Ok("off") => silent(socket),
        _ => panic!("run via tests/fixtures/udp_feedback.sh"),
    };
    for host in ["198.51.100.1", "2001:db8:3::1"] {
        let target = SocketAddr::new(host.parse().unwrap(), 443);
        let first = client(target);
        let other = client(target);
        let blocked = client(SocketAddr::new(target.ip(), 9000));
        // Falsifiers: a UDP reply, no feedback, feedback to an adjacent socket,
        // another response to a cached denial, or a response to an explicit block.
        first.send(&[1; 1200]).unwrap();
        expect(&first);
        silent(&other);
        first.send(&[2; 1200]).unwrap();
        silent(&first);
        blocked.send(&[3; 1200]).unwrap();
        silent(&blocked);
        // A negative cache keyed only by address would silence this independent flow.
        other.send(&[4; 1200]).unwrap();
        expect(&other);
        // This client sends a valid but too-small packet from another port.
        let tiny = client(target);
        tiny.send(&[0; 8]).unwrap();
        silent(&tiny);
    }
}
