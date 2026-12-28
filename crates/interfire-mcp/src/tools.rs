//! MCP tool bodies shared by the server and tests.

use interfire_proto::CLI_JSON_SCHEMA;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};

use crate::ipc::{exchange, frame_data};

/// Builds a successful structured tool result.
#[must_use]
pub fn tool_ok(command: &str, data: &Value) -> CallToolResult {
    CallToolResult::structured(json!({
        "schemaVersion": CLI_JSON_SCHEMA,
        "command": command,
        "data": data,
        "errors": [],
        "meta": { "runtime": "mcp", "format": "json" },
    }))
}

/// Builds a tool-level error with structured content.
#[must_use]
pub fn tool_error(code: &str, message: impl Into<String>, suggestions: &[&str]) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "schemaVersion": CLI_JSON_SCHEMA,
        "command": "error",
        "data": Value::Null,
        "errors": [{
            "error_code": code,
            "message": message.into(),
            "suggestions": suggestions,
        }],
        "meta": { "runtime": "mcp", "format": "json" },
    }))
}

fn query(socket: &str, request: &str, command: &str) -> CallToolResult {
    match exchange(socket, request) {
        Ok(frame) => match frame_data(command, &frame) {
            Ok(data) => tool_ok(command, &data),
            Err(error) => tool_error(
                &error,
                format!("daemon rejected {command}: {error}"),
                &["Check interfired is running and the socket path is correct."],
            ),
        },
        Err(error) => tool_error(
            "daemon_unreachable",
            error.to_string(),
            &["Start interfired, or pass --socket= / INTERFIRE_SOCKET."],
        ),
    }
}

fn require_confirm(confirm: bool) -> Option<CallToolResult> {
    if confirm {
        None
    } else {
        Some(tool_error(
            "confirm_required",
            "mutating tools require confirm=true",
            &["Retry the same tool with confirm set to true."],
        ))
    }
}

/// Read daemon status.
#[must_use]
pub fn status(socket: &str) -> CallToolResult {
    query(socket, "status", "status")
}

/// Ping the daemon.
#[must_use]
pub fn ping(socket: &str) -> CallToolResult {
    query(socket, "ping", "ping")
}

/// List durable rules.
#[must_use]
pub fn list_rules(socket: &str) -> CallToolResult {
    query(socket, "rule-list", "rules.list")
}

/// Recent audit events (connections and control-plane mutations).
#[must_use]
pub fn recent_events(socket: &str, limit: usize) -> CallToolResult {
    query(socket, &format!("audit-tail {limit}"), "audit.tail")
}

/// Owned nftables table status.
#[must_use]
pub fn network_status(socket: &str) -> CallToolResult {
    query(socket, "network-status", "network.status")
}

/// Pending connection prompts.
#[must_use]
pub fn list_prompts(socket: &str) -> CallToolResult {
    query(socket, "prompt-list", "prompts.list")
}

/// Observed processes and recent destinations.
#[must_use]
pub fn list_processes(socket: &str) -> CallToolResult {
    query(socket, "process-list", "processes")
}

/// Aggregate connection counters.
#[must_use]
pub fn stats_summary(socket: &str) -> CallToolResult {
    query(socket, "stats-summary", "stats.summary")
}

/// MUTATING: add a permanent outbound TCP rule.
#[must_use]
pub fn add_rule(
    socket: &str,
    confirm: bool,
    id: u64,
    executable: &str,
    verdict: &str,
    port: u16,
) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    if executable.is_empty() || executable.contains(char::is_whitespace) {
        return tool_error(
            "invalid_rule",
            "executable must be a non-empty path without whitespace",
            &["Pass an absolute executable path such as /usr/bin/curl."],
        );
    }
    query(
        socket,
        &format!("rule-add {id} {executable} {verdict} {port}"),
        "rules.add",
    )
}

/// MUTATING: delete a rule by id.
#[must_use]
pub fn remove_rule(socket: &str, confirm: bool, id: u64) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    query(socket, &format!("rule-delete {id}"), "rules.delete")
}

/// MUTATING: enable a stored rule.
#[must_use]
pub fn enable_rule(socket: &str, confirm: bool, id: u64) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    query(socket, &format!("rule-enable {id}"), "rules.enable")
}

/// MUTATING: disable a stored rule without deleting it.
#[must_use]
pub fn disable_rule(socket: &str, confirm: bool, id: u64) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    query(socket, &format!("rule-disable {id}"), "rules.disable")
}

/// MUTATING: pause enforcement (owned queue table removed when traffic is open).
#[must_use]
pub fn pause(socket: &str, confirm: bool) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    query(socket, "pause", "pause")
}

/// MUTATING: resume enforcement.
#[must_use]
pub fn resume(socket: &str, confirm: bool) -> CallToolResult {
    if let Some(error) = require_confirm(confirm) {
        return error;
    }
    query(socket, "resume", "resume")
}
