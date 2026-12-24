// SPDX-License-Identifier: AGPL-3.0-only

//! One-shot UDP port-unreachable feedback (ADR-0060). The caller can consume a
//! received packet's evidence, but cannot choose a recipient or supply a header.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use etherparse::{Icmpv4Header, Icmpv4Type, Ipv4Header, Ipv6Header, UdpHeader, icmpv4};
use socket2::{Domain, Protocol, Socket, Type};

type Lookup = dyn Fn(u32) -> io::Result<Option<[u8; 48]>> + Send + Sync;

struct Sender {
    v4: Socket,
    v6: Socket,
    lookup: Box<Lookup>,
    budget: Mutex<Budget>,
}

/// A daemon-scoped pair of marked ICMP sockets in the host namespace.
#[derive(Clone)]
pub struct Responder(Arc<Sender>);

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder").finish_non_exhaustive()
    }
}

impl Responder {
    /// Opens sockets with kernel-selected source addresses and IP headers.
    ///
    /// # Errors
    /// Both families and a nonzero daemon mark are required.
    pub fn new(
        mark: u32,
        lookup: impl Fn(u32) -> io::Result<Option<[u8; 48]>> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if mark == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let open = |domain, protocol| -> io::Result<Socket> {
            let socket = Socket::new(domain, Type::RAW, Some(protocol))?;
            socket.set_mark(mark)?;
            socket.set_nonblocking(true)?;
            socket.set_recv_buffer_size(0)?;
            Ok(socket)
        };
        Ok(Self(Arc::new(Sender {
            v4: open(Domain::IPV4, Protocol::ICMPV4)?,
            v6: open(Domain::IPV6, Protocol::ICMPV6)?,
            lookup: Box::new(lookup),
            budget: Mutex::new(Budget::default()),
        })))
    }

    pub(super) fn ticket(
        &self,
        token: u32,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Feedback {
        Feedback {
            responder: self.clone(),
            token,
            source,
            destination,
        }
    }
}

/// A move-only receipt for the original packet. It never enters the refusal cache.
#[derive(Debug)]
pub struct Feedback {
    responder: Responder,
    token: u32,
    source: SocketAddr,
    destination: SocketAddr,
}

impl Feedback {
    pub(crate) fn reject(self, payload: &[u8]) -> io::Result<bool> {
        let sender = &self.responder.0;
        let Some(headers) = (sender.lookup)(self.token)? else {
            return Ok(false);
        };
        let Some(message) = unreachable(&headers, self.source, self.destination, payload) else {
            return Ok(false);
        };
        let ip = self.source.ip();
        if !sender
            .budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(ip, Instant::now())
        {
            return Ok(false);
        }
        let socket = if ip.is_ipv4() { &sender.v4 } else { &sender.v6 };
        // Feedback is local or on-link only. Never follow the Internet default route.
        socket.send_to_with_flags(
            &message,
            &SocketAddr::new(ip, 0).into(),
            libc::MSG_DONTROUTE,
        )?;
        Ok(true)
    }
}

fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_loopback() && !v.is_link_local() && (1..224).contains(&v.octets()[0])
        }
        IpAddr::V6(v) => {
            !v.is_unspecified()
                && !v.is_loopback()
                && !v.is_multicast()
                && !v.is_unicast_link_local()
                && v.to_ipv4_mapped().is_none()
        }
    }
}

fn unreachable(
    headers: &[u8; 48],
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if !unicast(source.ip())
        || !unicast(destination.ip())
        || source.port() == 0
        || destination.port() == 0
    {
        return None;
    }
    // Limit growth to at most 48 bytes on a payload of at least 512 bytes.
    // Include as much as fits under the IPv4/IPv6 error size limits.
    if payload.len() < 512 {
        return None;
    }
    let (ip_len, limit) = match (source.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let (ip, _) = Ipv4Header::from_slice(headers).ok()?;
            if headers[0] != 0x45
                || ip.protocol != etherparse::ip_number::UDP
                || ip.is_fragmenting_payload()
                || ip.source != src.octets()
                || ip.destination != dst.octets()
                || usize::from(ip.total_len) != 28 + payload.len()
            {
                return None;
            }
            (20, 576)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let (ip, _) = Ipv6Header::from_slice(headers).ok()?;
            if ip.next_header != etherparse::ip_number::UDP
                || ip.source != src.octets()
                || ip.destination != dst.octets()
                || usize::from(ip.payload_length) != 8 + payload.len()
            {
                return None;
            }
            (40, 1280)
        }
        _ => return None,
    };
    let (udp, _) = UdpHeader::from_slice(&headers[ip_len..]).ok()?;
    if udp.source_port != source.port()
        || udp.destination_port != destination.port()
        || usize::from(udp.length) != 8 + payload.len()
    {
        return None;
    }
    let header_len = ip_len + 8;
    let quote_len = (header_len + payload.len()).min(limit - header_len);
    let quoted_payload = payload.get(..quote_len.checked_sub(header_len)?)?;
    let mut message = vec![0; 8 + quote_len];
    message[8..8 + header_len].copy_from_slice(&headers[..header_len]);
    message[8 + header_len..].copy_from_slice(quoted_payload);
    if source.is_ipv4() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::DestinationUnreachable(icmpv4::DestUnreachableHeader::Port),
            &message[8..],
        );
        message[..8].copy_from_slice(&icmp.to_bytes());
    } else {
        // Linux supplies the ICMPv6 checksum after choosing the source address.
        message[..2].copy_from_slice(&[1, 4]);
    }
    Some(message)
}

// A fixed one-second window. Every entry costs one global permit, so even
// continuous source churn cannot grow this table past the global limit.
#[derive(Default)]
struct Budget {
    start: Option<Instant>,
    total: u16,
    sources: HashMap<IpAddr, u8>,
}

impl Budget {
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self
            .start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.start = Some(now);
            self.total = 0;
            self.sources.clear();
        }
        if self.total >= 128 {
            return false;
        }
        let count = self.sources.entry(ip).or_default();
        if *count >= 8 {
            return false;
        }
        *count += 1;
        self.total += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn sample(v6: bool, n: usize) -> ([u8; 48], SocketAddr, SocketAddr, Vec<u8>) {
        let (ip, src, dst, header) = if v6 {
            let src = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
            let dst = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
            (
                PacketBuilder::ipv6(src.octets(), dst.octets(), 61),
                IpAddr::V6(src),
                IpAddr::V6(dst),
                48,
            )
        } else {
            (
                PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 61),
                IpAddr::from([192, 0, 2, 1]),
                IpAddr::from([192, 0, 2, 2]),
                28,
            )
        };
        let mut packet = Vec::new();
        ip.udp(12345, 443)
            .write(&mut packet, &vec![0x5a; n])
            .unwrap();
        let mut headers = [0; 48];
        headers[..header].copy_from_slice(&packet[..header]);
        (
            headers,
            SocketAddr::new(src, 12345),
            SocketAddr::new(dst, 443),
            packet,
        )
    }

    #[test]
    fn quotes_the_original_headers_and_bounds_the_response() {
        for v6 in [false, true] {
            let header = if v6 { 48 } else { 28 };
            for n in [0, 511, 512, 1200, 1500] {
                let (headers, source, dest, packet) = sample(v6, n);
                let result = unreachable(&headers, source, dest, &packet[header..]);
                // Falsifier: a short request cannot fund the minimal error.
                if n < 512 {
                    assert!(result.is_none());
                    continue;
                }
                let message = result.unwrap();
                assert_eq!(&message[8..], &packet[..message.len() - 8]);
                assert_eq!(
                    message.len() - 8,
                    (n + header).min(if v6 { 1232 } else { 548 })
                );
                if v6 {
                    assert_eq!(&message[..8], &[1, 4, 0, 0, 0, 0, 0, 0]);
                } else {
                    assert_eq!(&message[..2], &[3, 3]);
                    let sum = message
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
                        .sum::<u32>();
                    assert_eq!(sum % 65535, 0);
                }
            }
        }
    }

    #[test]
    fn mismatched_or_fragmented_evidence_cannot_authorize_feedback() {
        for v6 in [false, true] {
            let (mut h, src, dst, packet) = sample(v6, 1200);
            let data = &packet[packet.len() - 1200..];
            assert!(unreachable(&h, src, dst, data).is_some());
            // Falsifiers: same hosts but another socket, reversed direction,
            // truncated payload, different protocol or a fragmented request.
            assert!(unreachable(&h, SocketAddr::new(src.ip(), 12346), dst, data).is_none());
            assert!(unreachable(&h, dst, src, data).is_none());
            assert!(unreachable(&h, src, dst, &data[..1199]).is_none());
            h[6] = if v6 { 44 } else { 0x20 };
            assert!(unreachable(&h, src, dst, data).is_none());
        }
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:192.0.2.1",
        ] {
            assert!(!unicast(addr.parse().unwrap()));
        }
    }

    #[test]
    fn budget_is_shared_across_families_and_bounded_under_source_churn() {
        let mut budget = Budget::default();
        let now = Instant::now();
        let src = "2001:db8::1".parse().unwrap();
        for _ in 0..8 {
            assert!(budget.allow(src, now))
        }
        assert!(!budget.allow(src, now));
        for i in 1..=254 {
            assert_eq!(budget.allow(IpAddr::from([192, 0, 2, i]), now), i <= 120);
        }
        assert_eq!(budget.sources.len(), 121);
        assert!(!budget.allow(src, now + Duration::from_millis(999)));
        assert!(budget.allow(src, now + Duration::from_secs(1)));
        assert_eq!(budget.sources.len(), 1);
    }
}
