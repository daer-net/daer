// SPDX-License-Identifier: AGPL-3.0-only

//! NDJSON wire framing, envelopes, method catalog, and stable error codes.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{MAX_REQUEST_BYTES, PROTOCOL_VERSION};

/// Authorization scope of a bound Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SocketScope {
    /// Read-only inspection and telemetry (`/run/daer/status.sock`).
    Read,
    /// Full monitoring plus audited runtime control (`/run/daer/admin.sock`).
    Admin,
}

impl SocketScope {
    /// Whether this socket scope permits executing `method`.
    #[must_use]
    pub const fn allows(self, method: Method) -> bool {
        match (self, method.scope()) {
            (Self::Admin, _) | (Self::Read, MethodScope::Read) => true,
            (Self::Read, MethodScope::Write) => false,
        }
    }

    /// Canonical wire string for this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Admin => "admin",
        }
    }
}

/// Required privilege tier for an IPC method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MethodScope {
    /// Strictly non-mutating query or stream subscription.
    Read,
    /// Mutating or active-network administrative command (requires `admin.sock`).
    Write,
}

/// Every RPC method defined by `daer-ipc` v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Method {
    #[serde(rename = "system.info")]
    SystemInfo,
    #[serde(rename = "status.snapshot")]
    StatusSnapshot,
    #[serde(rename = "nodes.list")]
    NodesList,
    #[serde(rename = "groups.list")]
    GroupsList,
    #[serde(rename = "elections.list")]
    ElectionsList,
    #[serde(rename = "rules.list")]
    RulesList,
    #[serde(rename = "assets.status")]
    AssetsStatus,
    #[serde(rename = "flows.list")]
    FlowsList,
    #[serde(rename = "route.explain")]
    RouteExplain,
    #[serde(rename = "subscribe.metrics")]
    SubscribeMetrics,
    #[serde(rename = "subscribe.events")]
    SubscribeEvents,
    #[serde(rename = "election.set")]
    ElectionSet,
    #[serde(rename = "election.reset")]
    ElectionReset,
    #[serde(rename = "election.probe")]
    ElectionProbe,
    #[serde(rename = "flows.close")]
    FlowsClose,
    #[serde(rename = "daemon.reload")]
    DaemonReload,
}

impl Method {
    /// All methods in canonical declaration order.
    pub const ALL: &'static [Self] = &[
        Self::SystemInfo,
        Self::StatusSnapshot,
        Self::NodesList,
        Self::GroupsList,
        Self::ElectionsList,
        Self::RulesList,
        Self::AssetsStatus,
        Self::FlowsList,
        Self::RouteExplain,
        Self::SubscribeMetrics,
        Self::SubscribeEvents,
        Self::ElectionSet,
        Self::ElectionReset,
        Self::ElectionProbe,
        Self::FlowsClose,
        Self::DaemonReload,
    ];

    /// Wire name of the method.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemInfo => "system.info",
            Self::StatusSnapshot => "status.snapshot",
            Self::NodesList => "nodes.list",
            Self::GroupsList => "groups.list",
            Self::ElectionsList => "elections.list",
            Self::RulesList => "rules.list",
            Self::AssetsStatus => "assets.status",
            Self::FlowsList => "flows.list",
            Self::RouteExplain => "route.explain",
            Self::SubscribeMetrics => "subscribe.metrics",
            Self::SubscribeEvents => "subscribe.events",
            Self::ElectionSet => "election.set",
            Self::ElectionReset => "election.reset",
            Self::ElectionProbe => "election.probe",
            Self::FlowsClose => "flows.close",
            Self::DaemonReload => "daemon.reload",
        }
    }

    /// Parses a wire method name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "system.info" => Some(Self::SystemInfo),
            "status.snapshot" => Some(Self::StatusSnapshot),
            "nodes.list" => Some(Self::NodesList),
            "groups.list" => Some(Self::GroupsList),
            "elections.list" => Some(Self::ElectionsList),
            "rules.list" => Some(Self::RulesList),
            "assets.status" => Some(Self::AssetsStatus),
            "flows.list" => Some(Self::FlowsList),
            "route.explain" => Some(Self::RouteExplain),
            "subscribe.metrics" => Some(Self::SubscribeMetrics),
            "subscribe.events" => Some(Self::SubscribeEvents),
            "election.set" => Some(Self::ElectionSet),
            "election.reset" => Some(Self::ElectionReset),
            "election.probe" => Some(Self::ElectionProbe),
            "flows.close" => Some(Self::FlowsClose),
            "daemon.reload" => Some(Self::DaemonReload),
            _ => None,
        }
    }

    /// Authorization tier required by this method.
    #[must_use]
    pub const fn scope(self) -> MethodScope {
        match self {
            Self::SystemInfo
            | Self::StatusSnapshot
            | Self::NodesList
            | Self::GroupsList
            | Self::ElectionsList
            | Self::RulesList
            | Self::AssetsStatus
            | Self::FlowsList
            | Self::RouteExplain
            | Self::SubscribeMetrics
            | Self::SubscribeEvents => MethodScope::Read,
            Self::ElectionSet
            | Self::ElectionReset
            | Self::ElectionProbe
            | Self::FlowsClose
            | Self::DaemonReload => MethodScope::Write,
        }
    }

    /// Whether this method upgrades the connection to server-push streaming.
    #[must_use]
    pub const fn is_stream(self) -> bool {
        matches!(self, Self::SubscribeMetrics | Self::SubscribeEvents)
    }

    /// Whether this method performs bounded long-running network/reload work.
    #[must_use]
    pub const fn is_long_running(self) -> bool {
        matches!(self, Self::ElectionProbe | Self::DaemonReload)
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional client-supplied request correlation identifier, echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum RequestId {
    Int(i64),
    Str(String),
}

impl From<i64> for RequestId {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<String> for RequestId {
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<&str> for RequestId {
    fn from(value: &str) -> Self {
        Self::Str(value.to_owned())
    }
}

/// Stable machine-readable IPC error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedVersion,
    InvalidRequest,
    UnknownMethod,
    PermissionDenied,
    NotFound,
    ElectionRejected,
    ReloadRejected,
    ReloadInProgress,
    ProbeFailed,
    ProbeInProgress,
    StreamLimitReached,
    Timeout,
    Internal,
}

impl ErrorCode {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidRequest => "invalid_request",
            Self::UnknownMethod => "unknown_method",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::ElectionRejected => "election_rejected",
            Self::ReloadRejected => "reload_rejected",
            Self::ReloadInProgress => "reload_in_progress",
            Self::ProbeFailed => "probe_failed",
            Self::ProbeInProgress => "probe_in_progress",
            Self::StreamLimitReached => "stream_limit_reached",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error payload returned inside [`Response`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl ErrorBody {
    /// Creates an error payload without remediation text.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            remediation: None,
        }
    }

    /// Attaches an operator-facing remediation hint.
    #[must_use]
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }
}

/// Client-to-daemon NDJSON request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Wire protocol version; must equal [`PROTOCOL_VERSION`] (`1`).
    pub v: u32,
    /// Optional correlation ID echoed in the response and stream frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    /// Target method name (e.g. `"status.snapshot"`, `"election.set"`).
    pub method: String,
    /// Method-specific parameters object (defaults to `{}`).
    #[serde(default = "default_params")]
    pub params: Value,
}

fn default_params() -> Value {
    Value::Object(serde_json::Map::new())
}

impl Request {
    /// Builds a v1 request with empty params.
    #[must_use]
    pub fn new(method: Method) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: None,
            method: method.as_str().to_owned(),
            params: default_params(),
        }
    }

    /// Builds a v1 request with typed parameters.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if `params` cannot be converted to JSON.
    pub fn with_params<P: Serialize>(method: Method, params: &P) -> Result<Self, WireError> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            id: None,
            method: method.as_str().to_owned(),
            params: serde_json::to_value(params)?,
        })
    }

    /// Attaches a correlation identifier.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<RequestId>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Validates protocol version and parses the method.
    ///
    /// # Errors
    ///
    /// Returns a structured [`ErrorBody`] on version mismatch or unknown method.
    pub fn resolve(&self) -> Result<Method, ErrorBody> {
        if self.v != PROTOCOL_VERSION {
            return Err(ErrorBody::new(
                ErrorCode::UnsupportedVersion,
                format!(
                    "unsupported IPC protocol version {}; expected {PROTOCOL_VERSION}",
                    self.v
                ),
            ));
        }
        Method::parse(&self.method).ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::UnknownMethod,
                format!("unknown IPC method {:?}", self.method),
            )
            .with_remediation("Call `system.info` to list supported methods.")
        })
    }

    /// Deserializes `params` into a strongly typed parameter struct.
    ///
    /// # Errors
    ///
    /// Returns `invalid_request` when parameters do not match `P`.
    pub fn parse_params<P: for<'de> Deserialize<'de>>(&self) -> Result<P, ErrorBody> {
        serde_json::from_value(self.params.clone()).map_err(|error| {
            ErrorBody::new(
                ErrorCode::InvalidRequest,
                format!("invalid params for {}: {error}", self.method),
            )
        })
    }
}

/// Daemon-to-client NDJSON unary response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Response {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl Response {
    /// Builds a successful unary response from a serializable payload.
    pub fn ok<T: Serialize>(id: Option<RequestId>, generation: Option<String>, result: &T) -> Self {
        match serde_json::to_value(result) {
            Ok(value) => Self {
                v: PROTOCOL_VERSION,
                id,
                ok: true,
                generation,
                result: Some(value),
                error: None,
            },
            Err(error) => Self::err(
                id,
                generation,
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("failed to serialize IPC response: {error}"),
                ),
            ),
        }
    }

    /// Builds a failed unary response.
    #[must_use]
    pub fn err(id: Option<RequestId>, generation: Option<String>, error: ErrorBody) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: false,
            generation,
            result: None,
            error: Some(error),
        }
    }

    /// Extracts a typed result from a successful response.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] when the response carries an error or invalid result shape.
    pub fn into_result<T: for<'de> Deserialize<'de>>(self) -> Result<T, WireError> {
        if self.v != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(self.v));
        }
        if !self.ok {
            let error = self
                .error
                .unwrap_or_else(|| ErrorBody::new(ErrorCode::Internal, "unknown IPC failure"));
            return Err(WireError::Remote(error));
        }
        let value = self.result.ok_or(WireError::MissingResult)?;
        serde_json::from_value(value).map_err(WireError::Json)
    }
}

/// Kind of server-pushed stream frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StreamEventKind {
    /// Periodic real-time metrics tick (`subscribe.metrics`).
    Metrics,
    /// Live diagnostic event (`subscribe.events`).
    Log,
    /// Backpressure notice indicating the subscriber lagged and events were dropped.
    Lagged,
}

/// Daemon-to-client NDJSON stream push frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StreamFrame {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    pub event: StreamEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl StreamFrame {
    /// Builds a data-bearing stream frame.
    pub fn event<T: Serialize>(
        id: Option<RequestId>,
        event: StreamEventKind,
        seq: u64,
        ts_ms: u64,
        data: &T,
    ) -> Result<Self, WireError> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            id,
            event,
            seq: Some(seq),
            ts_ms,
            skipped: None,
            data: Some(serde_json::to_value(data)?),
        })
    }

    /// Builds a lag-notification frame when a bounded broadcast ring overruns.
    #[must_use]
    pub fn lagged(id: Option<RequestId>, skipped: u64, ts_ms: u64) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            event: StreamEventKind::Lagged,
            seq: None,
            ts_ms,
            skipped: Some(skipped),
            data: None,
        }
    }
}

/// Framing or protocol decoding error.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("IPC request exceeds maximum frame size of {MAX_REQUEST_BYTES} bytes")]
    FrameTooLarge,
    #[error("empty IPC frame")]
    EmptyFrame,
    #[error("unsupported IPC protocol version {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u32),
    #[error("IPC response succeeded without a result body")]
    MissingResult,
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC error [{}]: {}", .0.code, .0.message)]
    Remote(ErrorBody),
}

/// Serializes any wire message as a single newline-terminated NDJSON line.
///
/// # Errors
///
/// Returns a JSON serialization error if `message` cannot be encoded.
pub fn encode_line<T: Serialize>(message: &T) -> Result<Vec<u8>, WireError> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decodes one NDJSON request line, enforcing [`MAX_REQUEST_BYTES`].
///
/// # Errors
///
/// Returns [`WireError::FrameTooLarge`], [`WireError::EmptyFrame`], or [`WireError::Json`].
pub fn decode_request_line(line: &[u8]) -> Result<Request, WireError> {
    if line.len() > MAX_REQUEST_BYTES {
        return Err(WireError::FrameTooLarge);
    }
    let trimmed = trim_line(line);
    if trimmed.is_empty() {
        return Err(WireError::EmptyFrame);
    }
    Ok(serde_json::from_slice(trimmed)?)
}

/// Decodes one NDJSON unary response line.
///
/// # Errors
///
/// Returns [`WireError::EmptyFrame`] or [`WireError::Json`].
pub fn decode_response_line(line: &[u8]) -> Result<Response, WireError> {
    let trimmed = trim_line(line);
    if trimmed.is_empty() {
        return Err(WireError::EmptyFrame);
    }
    Ok(serde_json::from_slice(trimmed)?)
}

/// Decodes one NDJSON stream frame line.
///
/// # Errors
///
/// Returns [`WireError::EmptyFrame`] or [`WireError::Json`].
pub fn decode_stream_frame_line(line: &[u8]) -> Result<StreamFrame, WireError> {
    let trimmed = trim_line(line);
    if trimmed.is_empty() {
        return Err(WireError::EmptyFrame);
    }
    Ok(serde_json::from_slice(trimmed)?)
}

fn trim_line(mut line: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = line.split_last() {
        if last == b'\n' || last == b'\r' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_matrix_blocks_all_writes_on_read_socket() {
        let mut reads = 0usize;
        let mut writes = 0usize;
        for &method in Method::ALL {
            assert_eq!(Method::parse(method.as_str()), Some(method));
            assert!(SocketScope::Admin.allows(method));
            match method.scope() {
                MethodScope::Read => {
                    reads += 1;
                    assert!(SocketScope::Read.allows(method));
                }
                MethodScope::Write => {
                    writes += 1;
                    assert!(
                        !SocketScope::Read.allows(method),
                        "read-only socket must refuse {method}"
                    );
                }
            }
        }
        assert!(reads >= 10);
        assert!(writes >= 5);
    }

    #[test]
    fn request_round_trip_and_limits() {
        let req = Request::with_params(
            Method::ElectionSet,
            &serde_json::json!({"election": "proxy", "node": "hk-01"}),
        )
        .expect("encodes")
        .with_id(42);
        let wire = encode_line(&req).expect("ndjson");
        assert!(wire.ends_with(b"\n"));
        assert!(!wire[..wire.len() - 1].contains(&b'\n'));

        let decoded = decode_request_line(&wire).expect("decodes");
        assert_eq!(decoded, req);
        assert_eq!(decoded.resolve().expect("resolves"), Method::ElectionSet);

        let oversize = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert!(matches!(
            decode_request_line(&oversize),
            Err(WireError::FrameTooLarge)
        ));
        assert!(matches!(
            decode_request_line(b"\r\n"),
            Err(WireError::EmptyFrame)
        ));
    }

    #[test]
    fn unsupported_version_and_unknown_method_return_stable_codes() {
        let bad_ver = Request {
            v: 99,
            id: None,
            method: "system.info".to_owned(),
            params: default_params(),
        };
        assert_eq!(
            bad_ver.resolve().unwrap_err().code,
            ErrorCode::UnsupportedVersion
        );

        let bad_method = Request {
            v: PROTOCOL_VERSION,
            id: Some(RequestId::from("req-1")),
            method: "config.write".to_owned(),
            params: default_params(),
        };
        assert_eq!(
            bad_method.resolve().unwrap_err().code,
            ErrorCode::UnknownMethod
        );
    }
}
