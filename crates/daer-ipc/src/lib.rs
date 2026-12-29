// SPDX-License-Identifier: AGPL-3.0-only

//! Versioned NDJSON local Unix-socket IPC wire contract for `daer` (ADR-0068).
//!
//! This crate lives in Layer 1 and intentionally carries zero runtime, network,
//! eBPF, or logging dependencies. Both `daer` itself and external companion
//! frontends (Web BFFs, desktop clients, TUIs, telemetry exporters) consume the
//! exact same typed requests, responses, stream frames, and views.

pub mod types;
pub mod wire;

pub use types::*;
pub use wire::*;

/// Current NDJSON wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Current version of [`StatusSnapshot`].
pub const SNAPSHOT_SCHEMA: u32 = 1;

/// Maximum byte length of a single incoming NDJSON request line (including `\n`).
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// Default path of the read-only monitoring & inspection Unix socket.
pub const STATUS_SOCKET_PATH: &str = "/run/daer/status.sock";

/// Default path of the read-write administrative Unix socket.
pub const ADMIN_SOCKET_PATH: &str = "/run/daer/admin.sock";

/// Default crash-fallback snapshot file path.
pub const STATE_FILE_PATH: &str = "/run/daer/state.json";

/// Default interval in milliseconds for `subscribe.metrics`.
pub const DEFAULT_METRICS_INTERVAL_MS: u64 = 1_000;

/// Minimum allowed interval in milliseconds for `subscribe.metrics`.
pub const MIN_METRICS_INTERVAL_MS: u64 = 250;

/// Maximum allowed interval in milliseconds for `subscribe.metrics`.
pub const MAX_METRICS_INTERVAL_MS: u64 = 60_000;

/// Exports the combined JSON Schema describing the `daer-ipc` v1 wire contract.
#[cfg(feature = "schema")]
#[must_use]
pub fn contract_schema() -> serde_json::Value {
    let schema = schemars::schema_for!(types::ContractSchemaRoot);
    serde_json::to_value(schema).expect("IPC contract schema serializes to JSON")
}
