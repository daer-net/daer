// SPDX-License-Identifier: AGPL-3.0-only

//! Subscription fetching and decoding.
//!
//! Decode SIP008 JSON, plain link lists or base64-wrapped lists. The control plane
//! validates candidate membership before publishing a snapshot (ADR-0062). Treat
//! links, response bodies and request URLs as credentials in diagnostics.

use std::fmt;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::time::Duration;

use netune::{Client, RequestHead, SocketConfig};
use serde::{Deserialize, Serialize};

/// Which wire format a subscription body was decoded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Plain,
    Base64,
    Sip008,
}

impl Format {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Base64 => "base64",
            Self::Sip008 => "sip008",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionError {
    /// The HTTP fetch failed.
    Fetch(String),
    NoSupportedNodes,
    /// The response was not a success status.
    Status(u16),
    /// The body was larger than the configured cap.
    TooLarge {
        limit: usize,
    },
    /// None of the three formats matched.
    Undecodable {
        detail: String,
    },
    /// The cache could not be read or written.
    Cache(String),
}

impl fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSupportedNodes => f.write_str("no supported subscription nodes"),
            Self::Fetch(message) => write!(f, "fetch failed: {message}"),
            Self::Status(status) => write!(f, "server answered HTTP {status}"),
            Self::TooLarge { limit } => {
                write!(f, "response exceeded the {limit}-byte limit")
            }
            Self::Undecodable { detail } => write!(f, "unrecognised subscription body: {detail}"),
            Self::Cache(message) => write!(f, "cache: {message}"),
        }
    }
}

impl std::error::Error for SubscriptionError {}

/// Traffic and expiration info parsed from the `subscription-userinfo` HTTP header.
///
/// Panels encode this as `upload=<bytes>; download=<bytes>; total=<bytes>; expire=<unix_secs>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

impl SubscriptionUserInfo {
    /// Parses a `subscription-userinfo` header value.
    #[must_use]
    pub fn parse(header: &str) -> Option<Self> {
        let mut info = Self::default();
        let mut any = false;
        for part in header.split(';') {
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            let Ok(num) = value.trim().parse::<u64>() else {
                continue;
            };
            match key.trim().to_ascii_lowercase().as_str() {
                "upload" => {
                    info.upload = Some(num);
                    any = true;
                }
                "download" => {
                    info.download = Some(num);
                    any = true;
                }
                "total" => {
                    info.total = Some(num);
                    any = true;
                }
                "expire" => {
                    info.expire = Some(num);
                    any = true;
                }
                _ => {}
            }
        }
        any.then_some(info)
    }

    /// Total bytes used (`upload + download`).
    #[must_use]
    pub fn used(&self) -> Option<u64> {
        match (self.upload, self.download) {
            (Some(u), Some(d)) => Some(u.saturating_add(d)),
            (Some(u), None) => Some(u),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        }
    }
}

/// Optional metadata carried by a subscription response (body headers or HTTP headers).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionMetadata {
    /// `REMARKS=...` line in the subscription body.
    pub remarks: Option<String>,
    /// `STATUS=...` line in the subscription body.
    pub status: Option<String>,
    /// Parsed `subscription-userinfo` HTTP response header.
    pub user_info: Option<SubscriptionUserInfo>,
}

impl SubscriptionMetadata {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.remarks.is_none() && self.status.is_none() && self.user_info.is_none()
    }
}

/// The decoded contents of one subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub format: Format,
    /// Node links, in the order the server listed them.
    pub links: Vec<String>,
    /// Entries that were present but could not be understood. Reported, never
    /// silently dropped: a subscription that loses half its nodes must say so.
    pub rejected: Vec<String>,
    /// Non-node metadata lines (`REMARKS=`, `STATUS=`) and HTTP userinfo.
    pub metadata: SubscriptionMetadata,
}

impl Decoded {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }
}

/// The largest body we will read from a subscription endpoint.
///
/// A node link is ~100–400 bytes, so 8 MiB is ~20,000–80,000 nodes: far beyond any
/// real subscription and low enough that a hostile or misconfigured endpoint cannot
/// exhaust memory before the format check rejects it.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// Fetches and decodes `url`.
///
/// `socket_config` is applied to the netune TCP/TLS connector. The daemon passes its
/// `SO_MARK` here on a reload, when the datapath is already attached; a fetch that omitted
/// it would be captured by daer's own transparent listener.
///
/// # Errors
///
/// Every failure mode is reported; none is turned into an empty node list, because
/// "this subscription has no nodes" and "this subscription could not be read" lead
/// an operator to opposite conclusions.
pub async fn fetch(
    url: &str,
    timeout: Duration,
    socket_config: SocketConfig,
) -> Result<Decoded, SubscriptionError> {
    let outcome = fetch_body_conditional(url, None, timeout, socket_config).await?;
    let (body, user_info) = match outcome {
        FetchOutcome::Updated {
            bytes, user_info, ..
        } => (bytes, user_info),
        FetchOutcome::NotModified => (Vec::new(), None),
    };
    let mut decoded = decode(&body)?;
    decoded.metadata.user_info = user_info;
    Ok(decoded)
}

/// The outcome of an HTTP fetch that supports ETag conditional requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Server returned HTTP 304 Not Modified.
    NotModified,
    /// Server returned new body, with optional ETag and userinfo headers.
    Updated {
        bytes: Vec<u8>,
        etag: Option<String>,
        user_info: Option<SubscriptionUserInfo>,
    },
}

/// Fetches the raw body unconditionally.
pub async fn fetch_body(
    url: &str,
    timeout: Duration,
    socket_config: SocketConfig,
) -> Result<Vec<u8>, SubscriptionError> {
    match fetch_body_conditional(url, None, timeout, socket_config).await? {
        FetchOutcome::Updated { bytes, .. } => Ok(bytes),
        FetchOutcome::NotModified => Ok(Vec::new()),
    }
}

/// Fetches the body with support for `If-None-Match` (ETag) conditional requests.
pub async fn fetch_body_conditional(
    url: &str,
    etag: Option<&str>,
    timeout: Duration,
    socket_config: SocketConfig,
) -> Result<FetchOutcome, SubscriptionError> {
    let (target, path) = crate::http_target::parse(url)
        .map_err(|message| SubscriptionError::Fetch(message.to_owned()))?;
    let client = Client::builder()
        .socket_config(socket_config)
        .connect_timeout(Some(timeout))
        .max_redirects(5)
        .user_agent(format!("daer/{}", env!("CARGO_PKG_VERSION")))
        .build();

    let mut head = RequestHead::new(netune::Method::GET, path);
    if let Some(etag_val) = etag {
        head = head.with_header("if-none-match", etag_val);
    }

    let response = tokio::time::timeout(timeout, client.request(&target, head, None))
        .await
        .map_err(|_| SubscriptionError::Fetch("the fetch timed out".to_owned()))?
        .map_err(|error| SubscriptionError::Fetch(error.to_string()))?;

    if response.head.status.as_u16() == 304 {
        return Ok(FetchOutcome::NotModified);
    }

    if !response.head.status.is_success() {
        return Err(SubscriptionError::Status(response.head.status.as_u16()));
    }

    let resp_etag = response
        .head
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let user_info = response
        .head
        .headers
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(SubscriptionUserInfo::parse);

    // Reject on the declared length before reading, when the server told us.
    if let netune::BodyKind::Length(length) = response.head.body
        && length > MAX_BODY as u64
    {
        return Err(SubscriptionError::TooLarge { limit: MAX_BODY });
    }

    let mut body = response.body;
    let bytes = tokio::time::timeout(timeout, body.read_to_end())
        .await
        .map_err(|_| SubscriptionError::Fetch("the body timed out".to_owned()))?
        .map_err(|error| SubscriptionError::Fetch(error.to_string()))?;

    if bytes.len() > MAX_BODY {
        return Err(SubscriptionError::TooLarge { limit: MAX_BODY });
    }
    Ok(FetchOutcome::Updated {
        bytes: bytes.to_vec(),
        etag: resp_etag,
        user_info,
    })
}

/// Decodes a subscription body into node links.
///
/// # Errors
///
/// Returns [`SubscriptionError::Undecodable`] when no format matches, naming what
/// was tried.
pub fn decode(body: &[u8]) -> Result<Decoded, SubscriptionError> {
    // A BOM and a trailing newline are both common; neither is content.
    let text = std::str::from_utf8(body).map(|text| text.trim_start_matches('\u{feff}'));
    let text = text.unwrap_or_default();

    // SIP008 first: it is JSON, which no plain-text or base64 body starts with, and
    // its entries are server records rather than links — a format that only its own
    // parser can read.
    if let Some(decoded) = try_sip008(text) {
        return Ok(decoded);
    }
    if let Some(decoded) = try_links(text, Format::Plain) {
        return Ok(decoded);
    }
    if let Some(decoded) = try_base64(text) {
        return Ok(decoded);
    }

    Err(SubscriptionError::Undecodable {
        detail: format!(
            "{} bytes, tried SIP008 JSON, plain link lines and base64",
            body.len()
        ),
    })
}

/// Parses a body as one link per line.
fn try_links(text: &str, format: Format) -> Option<Decoded> {
    let mut links = Vec::new();
    let mut rejected = Vec::new();
    let mut metadata = SubscriptionMetadata::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if looks_like_link(line) {
            links.push(line.to_owned());
        } else if let Some(value) = line.strip_prefix("REMARKS=") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                metadata.remarks = Some(trimmed.to_owned());
            }
        } else if let Some(value) = line.strip_prefix("STATUS=") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                metadata.status = Some(trimmed.to_owned());
            }
        } else if line.starts_with("MAX=") {
            // Standard SSR/V2Ray subscription limit header; not a node link.
        } else {
            rejected.push(line.to_owned());
        }
    }
    if links.is_empty() {
        return None;
    }
    Some(Decoded {
        format,
        links,
        rejected,
        metadata,
    })
}

/// True when `line` is shaped like `scheme://…`.
///
/// The scheme is not checked against a known list: an unknown scheme must reach the
/// node parser, which reports it by name, rather than be discarded here as garbage.
fn looks_like_link(line: &str) -> bool {
    let Some((scheme, rest)) = line.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && !rest.is_empty()
        && scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

/// Parses a base64 body into links.
fn try_base64(text: &str) -> Option<Decoded> {
    // A base64 blob has no whitespace except line wrapping, so anything with a
    // scheme separator on the first line was already handled by `try_links`.
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let decoded = decode_base64(&compact)?;
    let decoded = String::from_utf8(decoded).ok()?;
    try_links(decoded.trim(), Format::Base64)
}

/// Decodes base64 with either alphabet, with or without padding.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    daer_primitives::encoding::decode_base64(input)
}

/// Parses a SIP008 document.
fn try_sip008(text: &str) -> Option<Decoded> {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let servers = value.get("servers")?.as_array()?;

    let mut links = Vec::new();
    let mut rejected = Vec::new();
    for server in servers {
        match sip008_link(server) {
            Ok(link) => links.push(link),
            Err(reason) => rejected.push(reason),
        }
    }
    if links.is_empty() {
        return None;
    }
    Some(Decoded {
        format: Format::Sip008,
        links,
        rejected,
        metadata: SubscriptionMetadata::default(),
    })
}

/// Renders one SIP008 server as an `ss://` link.
fn sip008_link(server: &serde_json::Value) -> Result<String, String> {
    let text = |key: &str| server.get(key).and_then(serde_json::Value::as_str);
    let id = text("id").unwrap_or("<no id>");
    let host = text("server").ok_or_else(|| format!("{id}: no server"))?;
    let port = server
        .get("server_port")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{id}: no server_port"))?;
    let method = text("method").ok_or_else(|| format!("{id}: no method"))?;
    let password = text("password").ok_or_else(|| format!("{id}: no password"))?;

    // `ss://` carries the cipher and password in URL-safe base64 of
    // `method:password`, which is what every shadowsocks client expects.
    let credentials = encode_base64_url(format!("{method}:{password}").as_bytes());
    let tag = text("remarks").unwrap_or(id);
    Ok(format!(
        "ss://{credentials}@{host}:{port}#{}",
        encode_percent(tag)
    ))
}

fn encode_base64_url(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = (u32::from(block[0]) << 16) | (u32::from(block[1]) << 8) | u32::from(block[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                let shift = 18 - index * 6;
                out.push(ALPHABET[((value >> shift) & 0x3f) as usize] as char);
            }
        }
    }
    out
}

/// Percent-encodes a link fragment.
fn encode_percent(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Preserve input order including rejected slots so replay assigns identical IDs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub format: Format,
    pub rejected: usize,
    pub links: Vec<String>,
    pub metadata: SubscriptionMetadata,
    pub fetched_at: u64,
}

impl Snapshot {
    pub fn new(decoded: Decoded) -> Self {
        Self {
            format: decoded.format,
            rejected: decoded.rejected.len(),
            links: decoded.links,
            metadata: decoded.metadata,
            fetched_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("link_count", &self.links.len())
            .field("fetched_at", &self.fetched_at)
            .finish_non_exhaustive()
    }
}

/// The on-disk cache for one subscription.
///
/// The cache is keyed by the subscription's tag, not by its URL: the URL carries a
/// token, and a file named after it would leak that token into directory listings
/// and backups.
#[derive(Debug, Clone)]
pub struct Cache {
    directory: PathBuf,
    tag: String,
}

impl Cache {
    /// A cache for `tag` under `directory`.
    ///
    /// The tag is sanitized so it cannot escape the directory: a tag is operator
    /// input, and `../` in it would otherwise write outside the cache root.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>, tag: &str) -> Self {
        Self {
            directory: directory.into(),
            tag: sanitize_tag(tag),
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.join(format!("{}.sub", self.tag))
    }

    /// Reads the cached node links, if any.
    ///
    /// # Errors
    ///
    /// A cache that exists but cannot be read is an error, not a miss: silently
    /// falling back to "no nodes" would hide a permissions problem behind an empty
    /// group.
    pub fn read(&self) -> Result<Option<Snapshot>, SubscriptionError> {
        let path = self.path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(SubscriptionError::Cache(format!(
                    "cannot read {}: {error}",
                    path.display()
                )));
            }
        };
        serde_json::from_str(&text).map(Some).map_err(|_| {
            SubscriptionError::Cache(format!(
                "invalid snapshot at {}, refresh the subscription online",
                path.display()
            ))
        })
    }

    /// Atomically replace a snapshot with a private file in the same directory.
    pub fn write(&self, snapshot: &Snapshot) -> Result<(), SubscriptionError> {
        std::fs::create_dir_all(&self.directory).map_err(|error| {
            SubscriptionError::Cache(format!(
                "cannot create {}: {error}",
                self.directory.display()
            ))
        })?;
        // The persisted nodes carry the operator's credentials. A foreground
        // `daer check` does not run under the unit's `UMask=0077`, so the cache
        // must set its own mode rather than inherit the caller's umask.
        std::fs::set_permissions(&self.directory, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                SubscriptionError::Cache(format!(
                    "cannot make {} private: {error}",
                    self.directory.display()
                ))
            },
        )?;
        let path = self.path();
        // A temp file in the same directory, then a rename: a crash mid-write must
        // not leave a truncated cache that the next start believes.
        let temporary = path.with_extension(format!("sub.{:016x}.tmp", fastrand::u64(..)));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| {
                SubscriptionError::Cache(format!("cannot create temporary cache: {error}"))
            })?;
        let mut publish = || -> std::io::Result<()> {
            let mut writer = std::io::BufWriter::new(&mut file);
            serde_json::to_writer(&mut writer, snapshot)?;
            writer.flush()?;
            drop(writer);
            file.sync_all()?;
            std::fs::rename(&temporary, &path)?;
            std::fs::File::open(&self.directory)?.sync_all()
        };
        publish().map_err(|error| {
            let _ = std::fs::remove_file(&temporary);
            SubscriptionError::Cache(format!("cannot publish {}: {error}", path.display()))
        })
    }
}

/// Preserve distinct subscription namespaces, including Unicode tags (ADR-0058).
fn sanitize_tag(tag: &str) -> String {
    let encoded = encode_percent(tag);
    if encoded.starts_with('.') || encoded.contains("..") {
        encoded.replace('.', "%2E")
    } else {
        encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_plain_lines() {
        let body = "ss://a@1.2.3.4:8388#one\n\ntrojan://p@b.example.com:443#two\n";
        let decoded = decode(body.as_bytes()).expect("decodes");
        assert_eq!(decoded.format, Format::Plain);
        assert_eq!(decoded.links.len(), 2);
        assert!(decoded.rejected.is_empty());
    }

    #[test]
    fn decodes_base64_with_either_alphabet() {
        let plain = "ss://a@1.2.3.4:8388#one\ntrojan://p@b.example.com:443#two";
        for encoded in [
            base64_standard(plain.as_bytes()),
            encode_base64_url(plain.as_bytes()),
        ] {
            let decoded = decode(encoded.as_bytes()).expect("decodes");
            assert_eq!(decoded.format, Format::Base64, "{encoded}");
            assert_eq!(decoded.links.len(), 2);
        }
    }

    #[test]
    fn decodes_base64_with_line_wrapping() {
        let plain = "ss://a@1.2.3.4:8388#one\ntrojan://p@b.example.com:443#two";
        let encoded = base64_standard(plain.as_bytes());
        let wrapped: String = encoded
            .as_bytes()
            .chunks(32)
            .map(|chunk| format!("{}\n", std::str::from_utf8(chunk).expect("ascii")))
            .collect();
        let decoded = decode(wrapped.as_bytes()).expect("decodes");
        assert_eq!(decoded.links.len(), 2);
    }

    #[test]
    fn decodes_sip008() {
        let body = r#"{
            "version": 1,
            "servers": [
                {"id":"a","remarks":"Tokyo","server":"1.2.3.4","server_port":8388,
                 "method":"aes-256-gcm","password":"hunter2"}
            ]
        }"#;
        let decoded = decode(body.as_bytes()).expect("decodes");
        assert_eq!(decoded.format, Format::Sip008);
        assert_eq!(decoded.links.len(), 1);
        // The rendered link must be a shadowsocks link the strict parser accepts.
        let link = &decoded.links[0];
        assert!(link.starts_with("ss://"), "{link}");
        let parsed =
            daer_proxy_protocols::shadowsocks::Link::parse(link).expect("the rendered link parses");
        assert_eq!(parsed.cipher.to_string(), "aes-256-gcm");
        assert_eq!(parsed.server, "1.2.3.4:8388");
    }

    #[test]
    fn a_sip008_entry_that_cannot_be_rendered_is_reported_not_dropped() {
        let body = r#"{"version":1,"servers":[
            {"id":"good","server":"1.2.3.4","server_port":8388,"method":"aes-256-gcm","password":"p"},
            {"id":"broken","server_port":1}
        ]}"#;
        let decoded = decode(body.as_bytes()).expect("decodes");
        assert_eq!(decoded.links.len(), 1);
        assert_eq!(decoded.rejected.len(), 1);
        assert!(
            decoded.rejected[0].contains("broken"),
            "{:?}",
            decoded.rejected
        );
    }

    #[test]
    fn comments_and_blank_lines_are_not_nodes() {
        let body = "# my subscription\n\nss://a@1.2.3.4:8388#one\n// note\n";
        let decoded = decode(body.as_bytes()).expect("decodes");
        assert_eq!(decoded.links.len(), 1);
        assert!(decoded.rejected.is_empty());
    }

    #[test]
    fn a_body_that_is_not_a_subscription_says_what_was_tried() {
        let error = decode(b"<html><body>captive portal</body></html>").expect_err("must fail");
        let message = error.to_string();
        assert!(message.contains("SIP008"), "{message}");
        assert!(message.contains("base64"), "{message}");
        assert!(
            !message.contains("html"),
            "never echo an untrusted body: {message}"
        );
    }

    #[test]
    fn an_empty_body_is_not_an_empty_subscription() {
        // "no nodes" and "unreadable" lead an operator to opposite conclusions.
        assert!(decode(b"").is_err());
        assert!(decode(b"   \n\n  ").is_err());
    }

    #[test]
    fn an_unknown_scheme_reaches_parsing_rather_than_being_discarded() {
        // The node parser must be the one to reject it, by name.
        let decoded = decode(b"vmess://eyJhZGQiOiJ4In0\n").expect("decodes");
        assert_eq!(decoded.links, ["vmess://eyJhZGQiOiJ4In0"]);
    }

    #[test]
    fn base64_decoding_handles_both_alphabets_and_missing_padding() {
        let cases = [
            ("aGVsbG8", b"hello".as_slice()),
            ("aGVsbG8=", b"hello".as_slice()),
            ("-_8", &[0xfb, 0xff][..]),
            ("+/8", &[0xfb, 0xff][..]),
        ];
        for (encoded, expected) in cases {
            assert_eq!(
                decode_base64(encoded).as_deref(),
                Some(expected),
                "{encoded}"
            );
        }
    }

    #[test]
    fn a_cache_round_trips_and_misses_cleanly() {
        let directory = std::env::temp_dir().join(format!("daer-sub-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let cache = Cache::new(&directory, "my_sub");

        assert!(cache.read().expect("read").is_none());
        let links = vec!["ss://a@1.2.3.4:8388#one".to_owned()];
        cache
            .write(&Snapshot {
                links: links.clone(),
                metadata: SubscriptionMetadata::default(),
                format: Format::Plain,
                rejected: 0,
                fetched_at: 1,
            })
            .expect("writes");
        assert_eq!(cache.read().expect("read").expect("present").links, links);
        let directory_mode = std::fs::metadata(&directory)
            .expect("cache directory metadata")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(cache.path())
            .expect("cache file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(directory_mode, 0o700, "cache directory must be private");
        assert_eq!(file_mode, 0o600, "cache file must be private");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_tag_cannot_escape_the_cache_directory() {
        let cache = Cache::new("/tmp/daer-cache", "../../etc/passwd");
        let path = cache.path().to_string_lossy().to_string();
        assert!(!path.contains(".."), "{path}");
        assert!(path.starts_with("/tmp/daer-cache/"), "{path}");
        assert_eq!(
            path, "/tmp/daer-cache/%2E%2E%2F%2E%2E%2Fetc%2Fpasswd.sub",
            "dots are kept inside a name but never as a component"
        );
    }

    #[test]
    fn different_subscription_names_never_share_an_escaped_key() {
        for (left, right) in [
            ("香港", "日本"),
            ("a.b", "a..b"),
            ("a+b", "a_b"),
            ("a+b", "a%2Bb"),
        ] {
            assert_ne!(sanitize_tag(left), sanitize_tag(right));
        }
        assert_eq!(sanitize_tag("my.sub"), "my.sub");
    }

    #[test]
    fn metadata_headers_are_captured_not_rejected() {
        let body = "REMARKS=Monthly Plan\nSTATUS=Traffic: 50 GiB/100 GiB\nMAX=10\n\nss://a@1.2.3.4:8388#one\n";
        let decoded = decode(body.as_bytes()).expect("decodes");
        assert_eq!(decoded.links.len(), 1);
        assert!(decoded.rejected.is_empty(), "{:?}", decoded.rejected);
        assert_eq!(decoded.metadata.remarks.as_deref(), Some("Monthly Plan"));
        assert_eq!(
            decoded.metadata.status.as_deref(),
            Some("Traffic: 50 GiB/100 GiB")
        );
    }

    #[test]
    fn parses_subscription_userinfo_header() {
        let parsed =
            SubscriptionUserInfo::parse("upload=100;download=200;total=1000;expire=1802448528")
                .expect("parses");
        assert_eq!(parsed.upload, Some(100));
        assert_eq!(parsed.download, Some(200));
        assert_eq!(parsed.used(), Some(300));
        assert_eq!(parsed.total, Some(1000));
        assert_eq!(parsed.expire, Some(1802448528));
        assert!(SubscriptionUserInfo::parse("invalid").is_none());
    }

    fn base64_standard(input: &[u8]) -> String {
        const PAD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let mut block = [0u8; 3];
            block[..chunk.len()].copy_from_slice(chunk);
            let value =
                (u32::from(block[0]) << 16) | (u32::from(block[1]) << 8) | u32::from(block[2]);
            for index in 0..4 {
                if index <= chunk.len() {
                    let shift = 18 - index * 6;
                    out.push(PAD[((value >> shift) & 0x3f) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }
}
