// SPDX-License-Identifier: AGPL-3.0-only

//! Enforces `[INV-IPC-01]` (ADR-0068): local-only, role-scoped Unix-socket IPC.
//!
//! Structural firewalls + negative-control wire tests:
//!
//! 1. `daer-ipc` lives in Layer 1 with zero runtime, transport, logging, or sibling `daer-*`
//!    dependencies so external Rust panels can depend on it cleanly.
//! 2. `daer-cli` links no HTTP or WebSocket server framework (ADR-0041, ADR-0068).
//! 3. Mutating params (`election.probe`, `daemon.reload`) strictly reject unknown fields such
//!    as `url` or `config_path` (SSRF and arbitrary-file-read defense).
//! 4. Read-only socket scope refuses every `MethodScope::Write` method, and dangerous methods
//!    (`config.write`, `daemon.stop`) do not exist in the protocol.

use std::collections::BTreeSet;
use std::process::Command;

use daer_ipc::{
    DaemonReloadParams, ElectionProbeParams, ErrorCode, Method, MethodScope, PROTOCOL_VERSION,
    Request, SocketScope, StatusSnapshot,
};

use crate::common::workspace_path;

fn resolved_metadata() -> serde_json::Value {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
        ])
        .arg(workspace_path("Cargo.toml"))
        .output()
        .expect("runs cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("metadata JSON")
}

const HTTP_WS_SERVER_CRATES: &[&str] = &[
    "axum",
    "actix-web",
    "warp",
    "rocket",
    "poem",
    "salvo",
    "tide",
    "tiny_http",
    "tokio-tungstenite",
    "tungstenite",
];

fn normal_closure(metadata: &serde_json::Value, package_name: &str) -> BTreeSet<String> {
    let packages = metadata["packages"].as_array().expect("packages array");
    let nodes = metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve nodes");
    let root_id = packages
        .iter()
        .find(|p| p["name"].as_str() == Some(package_name))
        .and_then(|p| p["id"].as_str())
        .unwrap_or_else(|| panic!("{package_name} is in workspace metadata"));

    let mut seen_ids = BTreeSet::new();
    let mut queue = vec![root_id.to_owned()];
    let mut names = BTreeSet::new();

    while let Some(current) = queue.pop() {
        let Some(node) = nodes.iter().find(|n| n["id"].as_str() == Some(&current)) else {
            continue;
        };
        for dep in node["deps"].as_array().into_iter().flatten() {
            let is_normal = dep["dep_kinds"].as_array().is_some_and(|kinds| {
                kinds
                    .iter()
                    .any(|kind| kind["kind"].is_null() || kind["kind"].as_str() == Some("normal"))
            });
            if !is_normal {
                continue;
            }
            let Some(dep_id) = dep["pkg"].as_str() else {
                continue;
            };
            if seen_ids.insert(dep_id.to_owned()) {
                if let Some(name) = packages
                    .iter()
                    .find(|p| p["id"].as_str() == Some(dep_id))
                    .and_then(|p| p["name"].as_str())
                {
                    names.insert(name.to_owned());
                }
                queue.push(dep_id.to_owned());
            }
        }
    }
    names
}

#[test]
fn daer_ipc_lives_in_layer_1_with_zero_runtime_or_transport_dependencies() {
    let metadata = resolved_metadata();
    let deps = normal_closure(&metadata, "daer-ipc");

    for forbidden in ["tokio", "netune", "aya", "tracing", "tracing-subscriber"] {
        assert!(
            !deps.contains(forbidden),
            "`daer-ipc` must remain a pure Layer 1 wire-contract crate ([INV-IPC-01]), but it \
             depends on `{forbidden}`. Closure: {deps:?}"
        );
    }
    let sibling_daer: Vec<&String> = deps.iter().filter(|n| n.starts_with("daer-")).collect();
    assert!(
        sibling_daer.is_empty(),
        "`daer-ipc` must not depend on sibling `daer-*` crates: {sibling_daer:?}"
    );
    for forbidden in HTTP_WS_SERVER_CRATES {
        assert!(
            !deps.contains(*forbidden),
            "`daer-ipc` must not pull HTTP/WebSocket crate `{forbidden}`"
        );
    }
}

#[test]
fn daer_cli_links_no_http_or_websocket_control_server() {
    let metadata = resolved_metadata();
    let deps = normal_closure(&metadata, "daer-cli");

    for forbidden in HTTP_WS_SERVER_CRATES {
        assert!(
            !deps.contains(*forbidden),
            "`daer-cli` links `{forbidden}`, violating ADR-0041 / ADR-0068 ([INV-IPC-01]): \
             daer exposes local Unix sockets only, never an HTTP/WebSocket control server."
        );
    }
}

#[test]
fn ipc_contract_schema_and_scope_matrix_are_complete_and_forbid_unsafe_methods() {
    let schema = daer_ipc::contract_schema();
    assert!(schema.is_object(), "schema must be a JSON object");
    assert!(
        schema
            .get("$defs")
            .or_else(|| schema.get("definitions"))
            .is_some(),
        "schema must include definitions for all wire structs"
    );

    // Every declared method round-trips and enforces read-only vs admin isolation.
    for &method in Method::ALL {
        assert_eq!(Method::parse(method.as_str()), Some(method));
        assert!(SocketScope::Admin.allows(method));
        assert_eq!(
            SocketScope::Read.allows(method),
            method.scope() == MethodScope::Read
        );
    }

    // Negative controls: config editing and process termination are deliberately absent.
    for forbidden in [
        "config.write",
        "config.set",
        "daemon.stop",
        "daemon.restart",
        "exec",
    ] {
        assert!(
            Method::parse(forbidden).is_none(),
            "unsafe method `{forbidden}` must not exist in daer-ipc"
        );
    }
}

#[test]
fn control_params_reject_arbitrary_urls_and_config_paths() {
    // Falsifier: SSRF defense (ADR-0047, ADR-0068) — election.probe must reject any `url` field.
    let probe_with_url = Request {
        v: PROTOCOL_VERSION,
        id: None,
        method: Method::ElectionProbe.as_str().to_owned(),
        params: serde_json::json!({
            "election": "proxy",
            "url": "http://169.254.169.254/latest/meta-data/"
        }),
    };
    assert_eq!(
        probe_with_url
            .parse_params::<ElectionProbeParams>()
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );

    // Falsifier: arbitrary-file-read defense — daemon.reload must reject client-supplied paths.
    let reload_with_path = Request {
        v: PROTOCOL_VERSION,
        id: None,
        method: Method::DaemonReload.as_str().to_owned(),
        params: serde_json::json!({
            "scope": "all",
            "config_path": "/etc/shadow"
        }),
    };
    assert_eq!(
        reload_with_path
            .parse_params::<DaemonReloadParams>()
            .unwrap_err()
            .code,
        ErrorCode::InvalidRequest
    );
}

#[test]
fn status_snapshot_remains_compatible_with_schema_1_state_files() {
    let legacy = serde_json::json!({
        "schema": 1,
        "run_id": "r0000000000000001",
        "pid": 42,
        "uptime_secs": 7,
        "generation": {
            "id": "gen2",
            "policy_hash": "sha256:00",
            "rules": 3,
            "groups": 1,
            "nodes": 2,
            "warnings": [],
        },
        "datapath": {"attached": true, "namespace": "daer0ns", "port": 12345},
        "flows": {"in_flight": 1, "accepted": 9, "failed": 2, "rejected": 0, "exhausted": 0, "panicked": 0},
        "dns": {"hits": 1, "stale_hits": 0, "misses": 2, "upstream_errors": 0},
        "datagram": {"sessions_opened": 1, "to_upstream": 4, "to_client": 5, "dropped_full": 0, "dropped_failed": 0},
    });
    let parsed: StatusSnapshot =
        serde_json::from_value(legacy).expect("legacy schema=1 state file parses cleanly");
    assert_eq!(parsed.schema, 1);
    assert_eq!(parsed.flows.to_upstream, 0);
    assert_eq!(parsed.flows.to_client, 0);
}
