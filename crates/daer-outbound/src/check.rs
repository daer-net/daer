// SPDX-License-Identifier: AGPL-3.0-only

//! Node connectivity checks.
//!
//! Port of the probe in `connectivity_check.go`, with the transport delegated to
//! [`netune`]:
//!
//! * [`HttpChecker`] performs the `tcp_check_url` request (HEAD by default) to a
//!   *specific* address while presenting the URL's host as `Host` and TLS SNI.
//! * [`TcpChecker`] measures a bare TCP handshake.
//!
//! The check URL host is resolved once per IP family and every resolved
//! address, so both checkers take an [`IpAddr`]/[`SocketAddr`] rather than a
//! hostname. That also keeps DNS cost out of the measured latency.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use daer_config::TimeSpan;
use netune::{
    Client, ClientConfig, ConnectError, Connector, DatagramConnector, Established, Method, Pool,
    RequestHead, SocketConfig, Target, TcpConnector, TlsRouterConnector, UdpConnector,
};
use netune_trace::{DiagnosticPhase, TraceCollector};
use tokio::time::{Instant as TokioInstant, timeout_at};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    InvalidUrl(String),
    /// The probe did not finish within its deadline.
    Timeout,
    /// The transport failed; the message comes from netune.
    Request(String),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(message) => write!(f, "invalid check url: {message}"),
            Self::Timeout => f.write_str("check timed out"),
            Self::Request(message) => write!(f, "check failed: {message}"),
        }
    }
}

impl std::error::Error for CheckError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// A parsed `tcp_check_url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckUrl {
    target: Target,
    host: String,
    port: u16,
    path: String,
}

impl CheckUrl {
    pub fn parse(raw: &str) -> Result<Self, CheckError> {
        let (target, path) = crate::http_target::parse(raw)
            .map_err(|message| CheckError::InvalidUrl(message.to_owned()))?;
        let authority = target
            .authority
            .parse::<http::uri::Authority>()
            .map_err(|_| CheckError::InvalidUrl("invalid dial authority".to_owned()))?;
        let port = authority
            .port_u16()
            .ok_or_else(|| CheckError::InvalidUrl("missing dial port".to_owned()))?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        Ok(Self {
            target,
            host,
            port,
            path,
        })
    }

    pub fn scheme(&self) -> Scheme {
        if self.target.tls_server_name().is_some() {
            Scheme::Https
        } else {
            Scheme::Http
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn authority(&self) -> &str {
        &self.target.authority
    }

    /// Direct probes dial an IP, so they must supply the URL's Host explicitly.
    pub fn host_header(&self) -> &str {
        let suffix = match self.scheme() {
            Scheme::Http => ":80",
            Scheme::Https => ":443",
        };
        self.authority()
            .strip_suffix(suffix)
            .unwrap_or(self.authority())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpMethod {
    #[default]
    Head,
    Get,
}

impl HttpMethod {
    /// Parses `tcp-method`.
    ///
    /// # What is accepted, and why only this
    ///
    /// `HEAD` and `GET` are the two methods a probe can meaningfully issue: it reads no body and
    /// discards the response, so anything else (`PROPFIND`, `CONNECT`) would either need a body or
    /// is not a request this client can frame. The schema's enumeration is derived from this list,
    /// so a value it advertises is a value that works — the alternative, advertising `PROPFIND`
    /// and silently probing with `HEAD`, is exactly the "accepted and ignored" failure ADR-0006
    /// removed elsewhere.
    ///
    /// # Errors
    ///
    /// Returns a message naming the method and the two that are supported.
    pub fn parse(raw: &str) -> Result<Self, CheckError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "HEAD" => Ok(Self::Head),
            "GET" => Ok(Self::Get),
            other => Err(CheckError::InvalidUrl(format!(
                "{other:?} is not a probe method; this build issues HEAD or GET"
            ))),
        }
    }

    /// The canonical spelling, which is what the JSON Schema advertises.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Head => "HEAD",
            Self::Get => "GET",
        }
    }

    /// Every method this build can issue, in schema order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Head, Self::Get]
    }

    fn as_netune(self) -> Method {
        match self {
            Self::Head => Method::HEAD,
            Self::Get => Method::GET,
        }
    }
}

/// Performs the HTTP probe for `tcp_check_url`.
pub struct HttpChecker {
    client: Client,
    method: HttpMethod,
    timeout: Duration,
}

impl fmt::Debug for HttpChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpChecker")
            .field("method", &self.method)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpChecker {
    /// Applies daer's socket options (notably `SO_MARK`) to the probe sockets.
    #[must_use]
    pub fn with_socket_config(self, config: SocketConfig) -> Self {
        Self {
            client: Self::client(config),
            ..self
        }
    }

    fn client(config: SocketConfig) -> Client {
        Client::builder()
            .socket_config(config)
            .connect_timeout(None)
            .tls_handshake_timeout(None)
            .h2_handshake_timeout(None)
            .max_redirects(0)
            .build()
    }

    pub fn new(method: HttpMethod, timeout: Duration) -> Self {
        Self {
            client: Self::client(SocketConfig::default()),
            method,
            timeout,
        }
    }

    /// Performs the same request **through an already-established tunnel**.
    ///
    /// # Why this exists
    ///
    /// `daer probe node --url` used to write a hand-built `GET … HTTP/1.1` line straight into the
    /// tunnel stream. That is correct for `http://` and wrong for every `https://` URL: the
    /// bytes then go in cleartext to port 443, the peer answers a TLS alert (or a `400` from an
    /// edge that tolerates it), and the probe reports a broken node. Against a local reference
    /// node this was reproducible: the tunnel authenticated, `Xtls Unpadding` showed the block
    /// arriving, and the e2e tier still said `remote server closed connection without response
    /// bytes`.
    ///
    /// The fix reuses this crate's own HTTP stack rather than hand-writing a second one: a
    /// [`TunnelConnector`] hands the established stream to netune's client as if it were a fresh
    /// connection, and `TlsRouterConnector` then performs the TLS handshake *inside* the tunnel
    /// — which is what a TLS-bearing probe means.
    pub async fn check_through(
        &self,
        established: Established,
        url: &CheckUrl,
    ) -> Result<TimeSpan, CheckError> {
        let connector = TunnelConnector::new(established);
        let connector =
            TlsRouterConnector::platform_default(connector).with_handshake_timeout(None);
        let config = ClientConfig::default()
            .with_max_redirects(0)
            .with_h2_handshake_timeout(None);
        let client = Client::new(connector, Pool::default(), config);
        let head = RequestHead::new(self.method.as_netune(), url.path());
        self.measure(&client, &url.target, head).await
    }

    /// An explicit UDP requirement must traverse the same candidate as the URL.
    /// Both checks share the deadline. HTTP latency remains the ranking signal.
    pub async fn check_candidate(
        &self,
        established: Established,
        url: &CheckUrl,
        node: &crate::NodeDialer,
        dns: &[String],
    ) -> Result<TimeSpan, CheckError> {
        let http = self.check_through(established, url);
        if dns.is_empty() {
            return http.await;
        }
        let udp = UdpDnsChecker::new(self.timeout);
        let (latency, ()) = tokio::try_join!(http, udp.check_through(node, dns))?;
        Ok(latency)
    }

    /// Requests `url` from `addr` and returns the time to the response head.
    pub async fn check(&self, url: &CheckUrl, addr: IpAddr) -> Result<TimeSpan, CheckError> {
        let mut target = url.target.clone();
        target.authority = SocketAddr::new(addr, url.port()).to_string();
        let head = RequestHead::new(self.method.as_netune(), url.path())
            .with_header("host", url.host_header());
        self.measure(&self.client, &target, head).await
    }

    async fn measure(
        &self,
        client: &Client,
        target: &Target,
        head: RequestHead,
    ) -> Result<TimeSpan, CheckError> {
        let started = Instant::now();
        let response = tokio::time::timeout(self.timeout, client.request(target, head, None))
            .await
            .map_err(|_| CheckError::Timeout)?
            .map_err(|err| {
                if err.is_timeout() {
                    CheckError::Timeout
                } else {
                    CheckError::Request(err.to_string())
                }
            })?;
        let elapsed = started.elapsed();
        if !response.head.status.is_success() {
            return Err(CheckError::Request(format!(
                "unexpected HTTP status {}",
                response.head.status
            )));
        }
        Ok(TimeSpan::from_nanos(elapsed.as_nanos() as i64))
    }
}

/// A [`Connector`] that yields one already-established stream and then refuses.
///
/// The seam that lets netune's HTTP client run *inside* a proxy tunnel: the tunnel is
/// established by the node dialer (VLESS + REALITY + Vision, SOCKS5, …), and the client then
/// speaks TLS and HTTP over it as if it had dialled the target itself.
///
/// One-shot on purpose. A pool that reused this connector would hand a second request a stream
/// that is already carrying the first one's bytes, so a second `connect` is an error rather than
/// a silent alias.
struct TunnelConnector {
    established: Mutex<Option<Established>>,
}

impl TunnelConnector {
    fn new(established: Established) -> Self {
        Self {
            established: Mutex::new(Some(established)),
        }
    }
}

impl fmt::Debug for TunnelConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConnector").finish_non_exhaustive()
    }
}

impl Connector for TunnelConnector {
    async fn connect(
        &self,
        _target: &Target,
        _recorder: &TraceCollector,
    ) -> Result<Established, netune::NetError> {
        self.established
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
            .ok_or_else(|| {
                netune::NetError::Connect(ConnectError::config(
                    DiagnosticPhase::Dispatch,
                    "the tunnel stream was already consumed; one request per tunnel",
                ))
            })
    }
}

/// Measures a bare TCP handshake through netune's connector, so the probe
/// shares the DNS, confinement and timeout behaviour of the data path.
pub struct TcpChecker {
    connector: TcpConnector,
    timeout: Duration,
}
impl fmt::Debug for TcpChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpChecker")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl TcpChecker {
    /// Applies daer's socket options (notably `SO_MARK`) to the probe socket.
    #[must_use]
    pub fn with_socket_config(mut self, config: SocketConfig) -> Self {
        self.connector = self.connector.with_socket_config(config);
        self
    }

    pub fn new(timeout: Duration) -> Self {
        Self {
            connector: TcpConnector::new().with_connect_timeout(Some(timeout)),
            timeout,
        }
    }

    pub async fn check(&self, addr: SocketAddr) -> Result<TimeSpan, CheckError> {
        let target = Target::plain(addr.to_string());
        let recorder = TraceCollector::disabled();

        let started = Instant::now();
        let established = self
            .connector
            .connect(&target, &recorder)
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    CheckError::Timeout
                } else {
                    CheckError::Request(err.to_string())
                }
            })?;
        let elapsed = started.elapsed();
        drop(established);
        Ok(TimeSpan::from_nanos(elapsed.as_nanos() as i64))
    }
}

/// Measures a DNS query/answer round trip over UDP through netune's datagram
/// connector, so the probe shares the data path's resolution, confinement and
/// socket options.
///
/// This is what the `udp-dns` configuration row has always meant and never had:
/// before netune gained a datagram path there was nothing to probe with, so the
/// row was dead. A QUIC-only node (hysteria2, tuic) cannot be health-checked over
/// TCP at all, and a node whose TCP handshake succeeds can still drop UDP, so a
/// TCP check cannot stand in for this one.
pub struct UdpDnsChecker {
    connector: UdpConnector,
    timeout: Duration,
}

impl fmt::Debug for UdpDnsChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpDnsChecker")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl UdpDnsChecker {
    /// Applies daer's socket options (notably `SO_MARK`) to the probe socket.
    #[must_use]
    pub fn with_socket_config(mut self, config: SocketConfig) -> Self {
        self.connector = self.connector.with_socket_config(config);
        self
    }

    pub fn new(timeout: Duration) -> Self {
        Self {
            connector: UdpConnector::new().with_connect_timeout(None),
            timeout,
        }
    }

    /// Probes `addr` by sending one DNS query and waiting for a reply.
    ///
    /// The reply is not parsed beyond its header: this measures reachability and
    /// latency, not an answer. Reading the 12-byte header is enough to tell a DNS
    /// server from a host that echoes, and it does not pull a DNS codec into the
    /// outbound crate — `daer-dns` depends on `daer-routing`, so importing it here
    /// would drag the routing and geodata crates into every outbound build for the
    /// sake of one probe.
    ///
    /// # Errors
    ///
    /// [`CheckError::Timeout`] when no reply arrives in time, and
    /// [`CheckError::Request`] when the transport fails or the peer answers
    /// something that cannot be a DNS response.
    pub async fn check(&self, addr: SocketAddr) -> Result<TimeSpan, CheckError> {
        Self::exchange(&self.connector, addr, self.timeout).await
    }

    /// Reserve time for each alternative. Never retry via the direct connector.
    pub async fn check_through(
        &self,
        node: &crate::NodeDialer,
        dns: &[String],
    ) -> Result<(), CheckError> {
        let deadline = TokioInstant::now() + self.timeout;
        let mut last = CheckError::Timeout;
        for (i, entry) in dns.iter().enumerate() {
            let addr = daer_config::ProbeSettings::dns_endpoint(entry)
                .ok_or_else(|| CheckError::Request("invalid UDP DNS target".into()))?;
            let daer_primitives::net::DatagramAdmission::Forward(connector) =
                node.datagram_for(addr)
            else {
                last = CheckError::Request(format!("node cannot carry UDP to {addr}"));
                continue;
            };
            let remaining = deadline.saturating_duration_since(TokioInstant::now());
            let budget = remaining / u32::try_from(dns.len() - i).unwrap_or(u32::MAX);
            match Self::exchange(connector.as_ref(), addr, budget).await {
                Ok(_) => return Ok(()),
                Err(error) => last = error,
            }
        }
        Err(CheckError::Request(format!(
            "through-node UDP DNS probe failed: {last}"
        )))
    }

    async fn exchange(
        connector: &dyn DatagramConnector,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<TimeSpan, CheckError> {
        let recorder = TraceCollector::disabled();
        let started = Instant::now();
        let deadline = TokioInstant::now() + timeout;

        let session = timeout_at(deadline, connector.connect(&addr.to_string(), &recorder))
            .await
            .map_err(|_| CheckError::Timeout)?
            .map_err(|err| {
                if err.is_timeout() {
                    CheckError::Timeout
                } else {
                    CheckError::Request(err.to_string())
                }
            })?;

        let mut query = dns_probe_query();
        query[..2].copy_from_slice(&fastrand::u16(..).to_be_bytes());
        timeout_at(deadline, session.datagrams.send(&query))
            .await
            .map_err(|_| CheckError::Timeout)?
            .map_err(|err| CheckError::Request(err.to_string()))?;

        // A DNS/UDP reply is at most 512 bytes without EDNS, but a server that
        // ignores the limit may send more; size from the session so the kernel
        // cannot truncate a reply into a false negative.
        let mut buffer = vec![0u8; session.datagrams.max_datagram_size().clamp(512, 4096)];
        let received = timeout_at(deadline, session.datagrams.recv(&mut buffer))
            .await
            .map_err(|_| CheckError::Timeout)?
            .map_err(|err| CheckError::Request(err.to_string()))?;

        let elapsed = started.elapsed();
        drop(session);

        if !is_dns_response(&buffer[..received]) || buffer[..2] != query[..2] {
            return Err(CheckError::Request(format!(
                "{addr} answered {} bytes that are not a DNS response",
                received
            )));
        }
        Ok(TimeSpan::from_nanos(elapsed.as_nanos() as i64))
    }
}

/// The probe query: `A` for `example.com`, ID 0, recursion desired.
///
/// A fixed, well-known name so the probe cannot be distinguished from ordinary
/// traffic by a node under test, and so no answer is ever needed from a cache
/// that happens to be warm.
fn dns_probe_query() -> Vec<u8> {
    let mut query = Vec::with_capacity(29);
    query.extend_from_slice(&0u16.to_be_bytes()); // ID
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // root
    query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    query
}

/// Whether `datagram` can be a DNS response: it has a header, and the QR bit says
/// "response".
///
/// Deliberately shallow. The probe's question is "did a DNS-speaking host answer
/// in time", and a full parse would be a codec this crate does not own.
fn is_dns_response(datagram: &[u8]) -> bool {
    const HEADER_LEN: usize = 12;
    // QR is the top bit of byte 2.
    datagram.len() >= HEADER_LEN && datagram[2] & 0x80 != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn parses_check_urls() {
        let url = CheckUrl::parse("http://cp.cloudflare.com").expect("parses");
        assert_eq!(url.scheme(), Scheme::Http);
        assert_eq!(url.host(), "cp.cloudflare.com");
        assert_eq!(url.port(), 80);
        assert_eq!(url.path(), "/");
        assert_eq!(url.host_header(), "cp.cloudflare.com");

        let url = CheckUrl::parse("https://example.com:8443/generate_204").expect("parses");
        assert_eq!(url.scheme(), Scheme::Https);
        assert_eq!(url.port(), 8443);
        assert_eq!(url.path(), "/generate_204");
        assert_eq!(url.host_header(), "example.com:8443");

        let url = CheckUrl::parse("https://[2001:db8::1]:443/").expect("parses");
        assert_eq!(url.host(), "2001:db8::1");
        assert_eq!(url.authority(), "[2001:db8::1]:443");
        assert_eq!(url.host_header(), "[2001:db8::1]");
        assert_eq!(url.port(), 443);
    }

    #[test]
    fn rejects_unusable_check_urls() {
        assert!(CheckUrl::parse("cp.cloudflare.com").is_err());
        assert!(CheckUrl::parse("ftp://example.com").is_err());
        assert!(CheckUrl::parse("http://:80").is_err());
        assert!(CheckUrl::parse("http://example.com:notaport").is_err());
    }

    #[tokio::test]
    async fn http_check_measures_a_real_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accepts");
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
        });

        let url = CheckUrl::parse(&format!("http://example.com:{}/", addr.port())).expect("parses");
        let checker = HttpChecker::new(HttpMethod::Head, Duration::from_secs(2));
        let latency = checker.check(&url, addr.ip()).await.expect("checks");
        assert!(latency.as_nanos() > 0);
    }

    #[tokio::test]
    async fn http_error_response_cannot_admit_a_broken_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let url = CheckUrl::parse(&format!("http://example.com:{}/", addr.port())).unwrap();
        let checker = HttpChecker::new(HttpMethod::Get, Duration::from_secs(2));
        assert!(
            matches!(checker.check(&url, addr.ip()).await, Err(CheckError::Request(message)) if message.contains("502"))
        );
    }

    #[tokio::test]
    async fn http_check_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accepts");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let url = CheckUrl::parse(&format!("http://example.com:{}/", addr.port())).expect("parses");
        let checker = HttpChecker::new(HttpMethod::Head, Duration::from_millis(100));
        let error = checker.check(&url, addr.ip()).await.expect_err("times out");
        assert_eq!(error, CheckError::Timeout);
    }

    #[tokio::test]
    async fn udp_dns_check_measures_a_query_round_trip() {
        // A minimal DNS server: read one query, answer it as a response with the
        // same ID, so the probe's header check is exercised on the happy path.
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("binds");
        let addr = server.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (received, from) = server.recv_from(&mut buffer).await.expect("recv");
            let mut reply = buffer[..received].to_vec();
            reply[2] |= 0x80; // QR = response
            let _ = server.send_to(&reply, from).await;
        });

        let checker = UdpDnsChecker::new(Duration::from_secs(2));
        let latency = checker.check(addr).await.expect("checks");
        assert!(latency.as_nanos() > 0);
    }

    #[tokio::test]
    async fn udp_admission_uses_the_proxy_and_rejects_an_unrelated_reply() {
        // A direct probe cannot reach the test-net destination. The relay sees
        // the exact destination and returns either the queried ID or a different ID.
        for valid in [true, false] {
            let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let node = crate::NodeDialer::from_link(
                &format!("socks5://{}", control.local_addr().unwrap()),
                crate::DialerOptions::new(None, Duration::from_secs(2)),
            )
            .unwrap();
            let fixture = tokio::spawn(async move {
                let (mut stream, _) = control.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 3, 0, 1]);
                let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
                stream.write_all(&bound).await.unwrap();
                let mut packet = [0; 512];
                let (n, from) = relay.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..10], &[0, 0, 0, 1, 192, 0, 2, 1, 0, 53]);
                packet[12] |= 0x80;
                if !valid {
                    packet[10] ^= 1;
                }
                relay.send_to(&packet[..n], from).await.unwrap();
            });
            let result = UdpDnsChecker::new(Duration::from_secs(2))
                .check_through(&node, &["192.0.2.1".into()])
                .await;
            tokio::time::timeout(Duration::from_secs(2), fixture)
                .await
                .unwrap()
                .unwrap();
            if valid {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(CheckError::Request(message)) if message.contains("not a DNS response"))
                );
            }
        }
    }

    #[tokio::test]
    async fn udp_dns_check_times_out_when_nothing_answers() {
        // Bind but never reply: the deadline must fire rather than hang the
        // health check forever.
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("binds");
        let addr = server.local_addr().expect("addr");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let checker = UdpDnsChecker::new(Duration::from_millis(100));
        let error = checker.check(addr).await.expect_err("times out");
        assert_eq!(error, CheckError::Timeout);
    }

    #[tokio::test]
    async fn udp_dns_check_refuses_a_non_dns_reply() {
        // A host that echoes the query verbatim is not a DNS server: the QR bit
        // is clear, so the answer must be rejected rather than counted as a
        // healthy node.
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("binds");
        let addr = server.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (received, from) = server.recv_from(&mut buffer).await.expect("recv");
            let _ = server.send_to(&buffer[..received], from).await;
        });

        let checker = UdpDnsChecker::new(Duration::from_secs(2));
        let error = checker
            .check(addr)
            .await
            .expect_err("echo is not a response");
        assert!(
            matches!(&error, CheckError::Request(message) if message.contains("not a DNS response")),
            "{error}"
        );
    }

    #[test]
    fn the_probe_query_is_a_well_formed_a_question() {
        let query = dns_probe_query();
        assert_eq!(query.len(), 29);
        assert_eq!(&query[0..2], &[0, 0], "ID 0");
        assert_eq!(&query[2..4], &[0x01, 0x00], "RD set, QR clear");
        assert_eq!(&query[4..6], &[0, 1], "one question");
        assert_eq!(&query[12..13], &[7], "first label length");
        assert_eq!(&query[13..20], b"example");
        assert_eq!(&query[20..21], &[3]);
        assert_eq!(&query[21..24], b"com");
        assert_eq!(query[24], 0, "root label");
        assert_eq!(&query[25..27], &[0, 1], "QTYPE A");
        assert_eq!(&query[27..29], &[0, 1], "QCLASS IN");
    }

    #[test]
    fn a_response_is_recognised_by_its_qr_bit_only() {
        // Header present, QR set.
        assert!(is_dns_response(&[0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]));
        // QR clear: a query, not a response.
        assert!(!is_dns_response(&[
            0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0
        ]));
        // Too short to hold a header.
        assert!(!is_dns_response(&[0, 0, 0x81]));
        assert!(!is_dns_response(&[]));
    }

    #[tokio::test]
    async fn tcp_check_measures_a_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accepts");
        });

        let checker = TcpChecker::new(Duration::from_secs(2));
        let latency = checker.check(addr).await.expect("checks");
        assert!(latency.as_nanos() > 0);
    }

    #[tokio::test]
    async fn tcp_check_reports_a_refused_connection() {
        // Bind then drop to get a port that is almost certainly closed.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        drop(listener);

        let checker = TcpChecker::new(Duration::from_millis(500));
        assert!(checker.check(addr).await.is_err());
    }
}
