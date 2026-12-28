//! Stable JSON encoding of `v1` IPC response frames for CLI and agents.

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    AuditTailRecord, DaemonStatus, DnsRow, NetworkStatus, ProcessRow, PromptRow, ProtocolError,
    RuleRow, StatsRow, StatsSummary, parse_error_message,
};

/// Documented schema identifier for `interfirectl --json` and MCP payloads.
pub const CLI_JSON_SCHEMA: &str = "interfire.cli.v1";

/// Failure while turning a daemon frame into JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum JsonEncodeError {
    /// Frame could not be parsed as the expected `v1` response.
    #[error("malformed IPC frame")]
    Protocol(#[from] ProtocolError),
    /// JSON serialization failed.
    #[error("json encode failed")]
    Serialize,
}

/// Map an IPC request line (`rule-list`, `status`, …) to the JSON `command` field.
#[must_use]
pub fn request_json_command(request: &str) -> String {
    let mut fields = request.split_whitespace();
    match fields.next() {
        Some("rule-list") => "rules.list".into(),
        Some("rule-add") => "rules.add".into(),
        Some("rule-delete") => "rules.delete".into(),
        Some("rule-enable") => "rules.enable".into(),
        Some("rule-disable") => "rules.disable".into(),
        Some("prompt-list") => "prompts.list".into(),
        Some("prompt-answer") => "prompts.answer".into(),
        Some("dns-list") => "dns.list".into(),
        Some("dns-note") => "dns.note".into(),
        Some("audit-tail") => "audit.tail".into(),
        Some("audit-subscribe") => "audit.subscribe".into(),
        Some("process-list") => "processes".into(),
        Some("network-status") => "network.status".into(),
        Some("network-install") => "network.install".into(),
        Some("network-remove") => "network.remove".into(),
        Some("traffic-block") => "traffic.block".into(),
        Some("traffic-unblock") => "traffic.unblock".into(),
        Some("stats-summary") => "stats.summary".into(),
        Some("stats-hosts") => "stats.hosts".into(),
        Some("stats-procs") => "stats.procs".into(),
        Some("stats-addrs") => "stats.addrs".into(),
        Some("stats-ports") => "stats.ports".into(),
        Some("stats-users") => "stats.users".into(),
        Some(other) => other.to_owned(),
        None => "status".into(),
    }
}

/// Encode one daemon response frame as a stable JSON object.
///
/// Success shape:
/// `{ "schema": "interfire.cli.v1", "ok": true, "command": "…", "data": … }`
///
/// Error shape:
/// `{ "schema": "interfire.cli.v1", "ok": false, "command": "…", "error": "…" }`
///
/// # Errors
///
/// Returns [`JsonEncodeError`] when the frame is not a recognized `v1` response
/// for `command`, or when serialization fails.
pub fn encode_cli_json(command: &str, frame: &str) -> Result<String, JsonEncodeError> {
    if let Some(error) = parse_error_message(frame) {
        return serialize(&json!({
            "schema": CLI_JSON_SCHEMA,
            "ok": false,
            "command": command,
            "error": error,
        }));
    }
    let data = response_data(command, frame)?;
    serialize(&json!({
        "schema": CLI_JSON_SCHEMA,
        "ok": true,
        "command": command,
        "data": data,
    }))
}

fn serialize(value: &Value) -> Result<String, JsonEncodeError> {
    serde_json::to_string(value).map_err(|_| JsonEncodeError::Serialize)
}

fn response_data(command: &str, frame: &str) -> Result<Value, JsonEncodeError> {
    match command {
        "ping" => pong_or(frame, json!({ "pong": true })),
        "status" => {
            Ok(serde_json::to_value(DaemonStatus::parse(frame)?).expect("status serializes"))
        }
        "rules.list" => Ok(rows(RuleRow::parse_frame(frame)?)),
        "prompts.list" => Ok(rows(PromptRow::parse_frame(frame)?)),
        "dns.list" => Ok(rows(DnsRow::parse_frame(frame)?)),
        "audit.tail" => Ok(rows(AuditTailRecord::parse_frame(frame)?)),
        "processes" => Ok(rows(ProcessRow::parse_frame(frame)?)),
        "network.status" => {
            Ok(serde_json::to_value(NetworkStatus::parse(frame)?)
                .expect("network status serializes"))
        }
        "stats.summary" => Ok(
            serde_json::to_value(StatsSummary::parse(frame)?).expect("stats summary serializes")
        ),
        "stats.hosts" => Ok(rows(StatsRow::parse_frame(frame, "stats-hosts")?)),
        "stats.procs" => Ok(rows(StatsRow::parse_frame(frame, "stats-procs")?)),
        "stats.addrs" => Ok(rows(StatsRow::parse_frame(frame, "stats-addrs")?)),
        "stats.ports" => Ok(rows(StatsRow::parse_frame(frame, "stats-ports")?)),
        "stats.users" => Ok(rows(StatsRow::parse_frame(frame, "stats-users")?)),
        "audit.subscribe" => subscribed(frame),
        "rules.add" | "rules.delete" | "rules.enable" | "rules.disable" | "prompts.answer"
        | "dns.note" | "pause" | "resume" | "network.install" | "network.remove"
        | "traffic.block" | "traffic.unblock" => pong_or(frame, json!({ "result": "pong" })),
        _ => Err(ProtocolError::Malformed.into()),
    }
}

fn rows<T: Serialize>(value: Vec<T>) -> Value {
    serde_json::to_value(value).expect("rows serialize")
}

fn pong_or(frame: &str, data: Value) -> Result<Value, JsonEncodeError> {
    if frame.trim() == "v1 pong" {
        Ok(data)
    } else {
        Err(ProtocolError::Malformed.into())
    }
}

fn subscribed(frame: &str) -> Result<Value, JsonEncodeError> {
    let line = frame.trim_end_matches(['\r', '\n']);
    let id = line
        .strip_prefix("v1 subscribed ")
        .ok_or(ProtocolError::Malformed)?;
    if id.is_empty() {
        return Err(ProtocolError::Malformed.into());
    }
    Ok(json!({ "id": id }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_status_and_error_envelopes() {
        let json = encode_cli_json(
            "status",
            "v1 status enforcement=none observation=degraded traffic=open traffic_machine=open traffic_user=open traffic_effective=open ipc_version=1 pid=42 rss_kib=6400 cpu_jiffies=1234\n",
        )
        .unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema"], CLI_JSON_SCHEMA);
        assert_eq!(value["ok"], true);
        assert_eq!(value["command"], "status");
        assert_eq!(value["data"]["enforcement"], "none");
        assert_eq!(value["data"]["pid"], 42);

        let error = encode_cli_json("rules.list", "v1 error unauthorized\n").unwrap();
        let value: Value = serde_json::from_str(&error).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], "unauthorized");
    }

    #[test]
    fn encodes_rule_list_and_maps_request_names() {
        assert_eq!(request_json_command("rule-list"), "rules.list");
        assert_eq!(request_json_command("network-status"), "network.status");
        let json =
            encode_cli_json("rules.list", "v1 rules 1|/bin/curl|Allow|443|enabled\n").unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["data"][0]["executable"], "/bin/curl");
        assert_eq!(value["data"][0]["enabled"], true);
    }

    #[test]
    fn encodes_read_and_mutate_frames() {
        let ping: Value =
            serde_json::from_str(&encode_cli_json("ping", "v1 pong\n").unwrap()).unwrap();
        assert_eq!(ping["data"]["pong"], true);

        let prompts: Value = serde_json::from_str(
            &encode_cli_json(
                "prompts.list",
                "v1 prompts 1|/bin/curl|127.0.0.1|443|tcp|12\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(prompts["data"][0]["destination"], "127.0.0.1");

        let dns: Value = serde_json::from_str(
            &encode_cli_json("dns.list", "v1 dns example.test|203.0.113.1|30\n").unwrap(),
        )
        .unwrap();
        assert_eq!(dns["data"][0]["hostname"], "example.test");

        let audit: Value = serde_json::from_str(
            &encode_cli_json("audit.tail", "v1 audit-tail 1|connect port=443\n").unwrap(),
        )
        .unwrap();
        assert_eq!(audit["data"][0]["sequence"], 1);

        let processes: Value = serde_json::from_str(
            &encode_cli_json(
                "processes",
                "v1 processes 42|99|1000|prompt|203.0.113.1:443/prompt|/usr/bin/curl|curl https://example\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(processes["data"][0]["pid"], 42);

        let network: Value = serde_json::from_str(
            &encode_cli_json(
                "network.status",
                "v1 network table=interfire queue=4242 state=missing rule=none\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(network["data"]["state"], "missing");

        let summary: Value = serde_json::from_str(
            &encode_cli_json(
                "stats.summary",
                "v1 stats-summary connections=3 denied=1 uptime_secs=42 rules=7 version=0.1.0 git=abc\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(summary["data"]["connections"], 3);

        for (command, label) in [
            ("stats.hosts", "stats-hosts"),
            ("stats.procs", "stats-procs"),
            ("stats.addrs", "stats-addrs"),
            ("stats.ports", "stats-ports"),
            ("stats.users", "stats-users"),
        ] {
            let frame = format!("v1 {label} example|4|2|1|1\n");
            let value: Value =
                serde_json::from_str(&encode_cli_json(command, &frame).unwrap()).unwrap();
            assert_eq!(value["data"][0]["hits"], 4);
        }

        let subscribed: Value = serde_json::from_str(
            &encode_cli_json("audit.subscribe", "v1 subscribed ui\n").unwrap(),
        )
        .unwrap();
        assert_eq!(subscribed["data"]["id"], "ui");

        let paused: Value =
            serde_json::from_str(&encode_cli_json("pause", "v1 pong\n").unwrap()).unwrap();
        assert_eq!(paused["data"]["result"], "pong");

        assert!(encode_cli_json("ping", "v1 status\n").is_err());
        assert!(encode_cli_json("unknown", "v1 pong\n").is_err());
        assert!(encode_cli_json("audit.subscribe", "v1 subscribed \n").is_err());
    }

    #[test]
    fn maps_remaining_request_names() {
        assert_eq!(
            request_json_command("rule-add 1 /bin/curl allow 443"),
            "rules.add"
        );
        assert_eq!(request_json_command("rule-delete 1"), "rules.delete");
        assert_eq!(request_json_command("rule-enable 1"), "rules.enable");
        assert_eq!(request_json_command("rule-disable 1"), "rules.disable");
        assert_eq!(request_json_command("prompt-list"), "prompts.list");
        assert_eq!(
            request_json_command("prompt-answer 1 allow once"),
            "prompts.answer"
        );
        assert_eq!(request_json_command("dns-list"), "dns.list");
        assert_eq!(
            request_json_command("dns-note example.test 1.2.3.4"),
            "dns.note"
        );
        assert_eq!(request_json_command("audit-tail 10"), "audit.tail");
        assert_eq!(
            request_json_command("audit-subscribe ui"),
            "audit.subscribe"
        );
        assert_eq!(request_json_command("process-list"), "processes");
        assert_eq!(request_json_command("network-install"), "network.install");
        assert_eq!(request_json_command("network-remove"), "network.remove");
        assert_eq!(
            request_json_command("traffic-block scope=user direction=out"),
            "traffic.block"
        );
        assert_eq!(
            request_json_command("traffic-unblock scope=user"),
            "traffic.unblock"
        );
        assert_eq!(request_json_command("stats-summary"), "stats.summary");
        assert_eq!(request_json_command("stats-hosts"), "stats.hosts");
        assert_eq!(request_json_command("stats-procs"), "stats.procs");
        assert_eq!(request_json_command("stats-addrs"), "stats.addrs");
        assert_eq!(request_json_command("stats-ports"), "stats.ports");
        assert_eq!(request_json_command("stats-users"), "stats.users");
        assert_eq!(request_json_command(""), "status");
        assert_eq!(request_json_command("pause"), "pause");
    }
}
