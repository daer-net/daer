// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, zero-work-when-idle broadcast tap for `subscribe.events` (ADR-0068).
//!
//! Installed as a `tracing_subscriber::fmt` JSON `MakeWriter` in `daer-cli` so live IPC
//! streaming subscribers observe structured diagnostic events without opening the root-only
//! `/run/daer/events.jsonl` file on disk. When zero subscribers are connected, `write`
//! returns immediately after a single atomic receiver-count check.

use std::io;
use std::sync::{Arc, OnceLock};

use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::broadcast;
use tracing_subscriber::fmt::MakeWriter;

const BROADCAST_CAPACITY: usize = 512;

/// One structured diagnostic event pushed to `subscribe.events` clients.
#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub ts_ms: u64,
    pub level: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    pub message: String,
    pub fields: Map<String, Value>,
}

/// Shared bounded event broadcast handle.
#[derive(Debug, Clone)]
pub struct EventBus {
    sender: broadcast::Sender<Arc<LiveEvent>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    /// Creates an isolated event bus.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self { sender }
    }

    /// Subscribes to live events; slow subscribers receive `RecvError::Lagged`.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<LiveEvent>> {
        self.sender.subscribe()
    }

    /// Publishes one event when at least one subscriber is connected.
    #[cfg(test)]
    pub fn publish(&self, event: LiveEvent) {
        if self.sender.receiver_count() > 0 {
            let _ = self.sender.send(Arc::new(event));
        }
    }

    /// Returns a `tracing_subscriber::fmt::MakeWriter` feeding this bus.
    #[must_use]
    pub fn make_writer(&self) -> EventTapMakeWriter {
        EventTapMakeWriter {
            sender: self.sender.clone(),
        }
    }
}

static GLOBAL_BUS: OnceLock<EventBus> = OnceLock::new();

/// Process-wide event bus shared between the CLI tracing subscriber and the IPC server.
#[must_use]
pub fn global_bus() -> EventBus {
    GLOBAL_BUS.get_or_init(EventBus::new).clone()
}

/// `MakeWriter` bridge for `tracing_subscriber::fmt::layer().json()`.
#[derive(Debug, Clone)]
pub struct EventTapMakeWriter {
    sender: broadcast::Sender<Arc<LiveEvent>>,
}

impl<'a> MakeWriter<'a> for EventTapMakeWriter {
    type Writer = EventTapWriter;

    fn make_writer(&'a self) -> Self::Writer {
        if self.sender.receiver_count() == 0 {
            EventTapWriter {
                sender: None,
                buffer: Vec::new(),
            }
        } else {
            EventTapWriter {
                sender: Some(self.sender.clone()),
                buffer: Vec::with_capacity(256),
            }
        }
    }
}

/// Per-event line buffer writing into [`EventBus`] on drop/newline.
#[derive(Debug)]
pub struct EventTapWriter {
    sender: Option<broadcast::Sender<Arc<LiveEvent>>>,
    buffer: Vec<u8>,
}

impl io::Write for EventTapWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.sender.is_some() {
            self.buffer.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for EventTapWriter {
    fn drop(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        if self.buffer.is_empty() || sender.receiver_count() == 0 {
            return;
        }
        let Ok(raw) = serde_json::from_slice::<Value>(&self.buffer) else {
            return;
        };
        let level = raw
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("info")
            .to_ascii_lowercase();
        let target = raw
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut fields = raw
            .get("fields")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let code = fields
            .get("event")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let flow_id = fields
            .get("flow_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let message = fields
            .remove("message")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let _ = sender.send(Arc::new(LiveEvent {
            ts_ms: super::now_ms(),
            level,
            target,
            code,
            flow_id,
            message,
            fields,
        }));
    }
}

/// Numeric severity ranking for `subscribe.events` `min_level` filtering.
#[must_use]
pub fn level_rank(level: &str) -> Option<u8> {
    match level.to_ascii_lowercase().as_str() {
        "trace" => Some(0),
        "debug" => Some(1),
        "info" => Some(2),
        "warn" | "warning" => Some(3),
        "error" => Some(4),
        _ => None,
    }
}

/// Evaluates whether `event` passes a subscriber's filter criteria.
#[must_use]
pub fn matches_filter(
    event: &LiveEvent,
    min_rank: u8,
    codes: &[String],
    flow_id: Option<&str>,
) -> bool {
    let rank = level_rank(&event.level).unwrap_or(2);
    if rank < min_rank {
        return false;
    }
    if let Some(want_flow) = flow_id
        && event.flow_id.as_deref() != Some(want_flow)
    {
        return false;
    }
    if !codes.is_empty() {
        let Some(code) = event.code.as_deref() else {
            return false;
        };
        if !codes.iter().any(|prefix| code.starts_with(prefix.as_str())) {
            return false;
        }
    }
    true
}
