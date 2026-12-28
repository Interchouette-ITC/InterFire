//! MCP server handler wiring `InterFire` tools.

use rmcp::{
    ErrorData, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars::{self, JsonSchema},
    tool, tool_handler, tool_router,
};
use serde::Deserialize;

use crate::tools;

/// `InterFire` MCP server bound to one daemon socket.
#[derive(Clone)]
pub struct InterFireMcp {
    socket: String,
    tool_router: ToolRouter<Self>,
}

impl InterFireMcp {
    /// Create a server that talks to `socket`.
    #[must_use]
    pub fn new(socket: impl Into<String>) -> Self {
        Self {
            socket: socket.into(),
            tool_router: Self::tool_router(),
        }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct EmptyInput {}

#[derive(Debug, Deserialize, JsonSchema)]
struct EventsInput {
    /// Maximum audit records to return (default 50).
    #[serde(default = "default_event_limit")]
    limit: usize,
}

const fn default_event_limit() -> usize {
    50
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ConfirmId {
    /// Must be true. Mutating tools refuse to run without explicit confirmation.
    confirm: bool,
    /// Rule id.
    id: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ConfirmOnly {
    /// Must be true. Mutating tools refuse to run without explicit confirmation.
    confirm: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AddRuleInput {
    /// Must be true. Mutating tools refuse to run without explicit confirmation.
    confirm: bool,
    /// Rule id.
    id: u64,
    /// Absolute executable path.
    executable: String,
    /// `allow`, `deny`, or `prompt`.
    verdict: String,
    /// Destination TCP port.
    port: u16,
}

#[tool_router]
#[allow(clippy::unused_async)]
impl InterFireMcp {
    #[tool(name = "ping", description = "Read-only: ping the InterFire daemon.")]
    async fn ping_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::ping(&self.socket))
    }

    #[tool(
        name = "status",
        description = "Read-only: daemon enforcement, observation, traffic, and process metrics."
    )]
    async fn status_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::status(&self.socket))
    }

    #[tool(
        name = "list_rules",
        description = "Read-only: list durable application rules, including enabled state."
    )]
    async fn list_rules_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::list_rules(&self.socket))
    }

    #[tool(
        name = "recent_events",
        description = "Read-only: recent audit events (connections and logged mutations)."
    )]
    async fn recent_events_tool(
        &self,
        Parameters(input): Parameters<EventsInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::recent_events(&self.socket, input.limit))
    }

    #[tool(
        name = "network_status",
        description = "Read-only: InterFire-owned nftables table and NFQUEUE state."
    )]
    async fn network_status_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::network_status(&self.socket))
    }

    #[tool(
        name = "list_prompts",
        description = "Read-only: pending connection prompts waiting for an operator answer."
    )]
    async fn list_prompts_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::list_prompts(&self.socket))
    }

    #[tool(
        name = "list_processes",
        description = "Read-only: observed processes, verdicts, and recent destinations."
    )]
    async fn list_processes_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::list_processes(&self.socket))
    }

    #[tool(
        name = "stats_summary",
        description = "Read-only: connection, deny, uptime, and rule counters."
    )]
    async fn stats_summary_tool(
        &self,
        Parameters(_input): Parameters<EmptyInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::stats_summary(&self.socket))
    }

    #[tool(
        name = "add_rule",
        description = "MUTATING: add a permanent outbound TCP rule. Requires confirm=true. The daemon logs the change to the audit trail."
    )]
    async fn add_rule_tool(
        &self,
        Parameters(input): Parameters<AddRuleInput>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::add_rule(
            &self.socket,
            input.confirm,
            input.id,
            &input.executable,
            &input.verdict,
            input.port,
        ))
    }

    #[tool(
        name = "remove_rule",
        description = "MUTATING: delete a rule by id. Requires confirm=true. The daemon logs the change to the audit trail."
    )]
    async fn remove_rule_tool(
        &self,
        Parameters(input): Parameters<ConfirmId>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::remove_rule(&self.socket, input.confirm, input.id))
    }

    #[tool(
        name = "enable_rule",
        description = "MUTATING: enable a stored rule so it participates in matching. Requires confirm=true. The daemon logs the change."
    )]
    async fn enable_rule_tool(
        &self,
        Parameters(input): Parameters<ConfirmId>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::enable_rule(&self.socket, input.confirm, input.id))
    }

    #[tool(
        name = "disable_rule",
        description = "MUTATING: disable a stored rule without deleting it. Requires confirm=true. The daemon logs the change."
    )]
    async fn disable_rule_tool(
        &self,
        Parameters(input): Parameters<ConfirmId>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::disable_rule(&self.socket, input.confirm, input.id))
    }

    #[tool(
        name = "pause",
        description = "MUTATING: pause enforcement. Requires confirm=true. The daemon logs the change to the audit trail."
    )]
    async fn pause_tool(
        &self,
        Parameters(input): Parameters<ConfirmOnly>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::pause(&self.socket, input.confirm))
    }

    #[tool(
        name = "resume",
        description = "MUTATING: resume enforcement. Requires confirm=true. The daemon logs the change to the audit trail."
    )]
    async fn resume_tool(
        &self,
        Parameters(input): Parameters<ConfirmOnly>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        Ok(tools::resume(&self.socket, input.confirm))
    }
}

#[tool_handler]
#[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
impl ServerHandler for InterFireMcp {
    fn get_info(&self) -> ServerConfig {
        let _ = &self.tool_router;
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Control InterFire through read-only tools (ping, status, list_rules, recent_events, network_status, list_prompts, list_processes, stats_summary) and mutating tools (add_rule, remove_rule, enable_rule, disable_rule, pause, resume). Every mutating tool requires confirm=true and is logged by the daemon.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn structured(result: rmcp::model::CallToolResult) -> serde_json::Value {
        result.structured_content.expect("structured content")
    }

    fn spawn_mock(expected: usize) -> (std::path::PathBuf, thread::JoinHandle<()>) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let socket = std::env::temp_dir().join(format!("interfire-mcp-server-{stamp}.sock"));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..expected {
                let (stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                let _ = reader.read_line(&mut request);
                let reply = mock_reply(request.trim());
                let mut stream = stream;
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (socket, handle)
    }

    fn mock_reply(request: &str) -> &'static str {
        match request {
            "v1 ping" => "v1 pong\n",
            "v1 status" => {
                "v1 status enforcement=none observation=degraded traffic=open traffic_machine=open traffic_user=open traffic_effective=open ipc_version=1 pid=1 rss_kib=1 cpu_jiffies=1\n"
            }
            "v1 rule-list" => "v1 rules\n",
            "v1 prompt-list" => "v1 prompts\n",
            "v1 process-list" => "v1 processes\n",
            "v1 network-status" => {
                "v1 network table=interfire queue=4242 state=missing rule=none\n"
            }
            "v1 stats-summary" => {
                "v1 stats-summary connections=0 denied=0 uptime_secs=0 rules=0 version=0.1.0 git=test\n"
            }
            request if request.starts_with("v1 audit-tail") => "v1 audit-tail\n",
            _ => "v1 pong\n",
        }
    }

    #[tokio::test]
    async fn read_tool_methods_round_trip_against_mock_daemon() {
        let (socket, server_thread) = spawn_mock(8);
        let server = InterFireMcp::new(socket.to_str().unwrap());
        assert_eq!(
            structured(
                server
                    .ping_tool(Parameters(EmptyInput::default()))
                    .await
                    .unwrap()
            )["data"]["pong"],
            true
        );
        assert_eq!(
            structured(
                server
                    .status_tool(Parameters(EmptyInput::default()))
                    .await
                    .unwrap()
            )["command"],
            "status"
        );
        let _ = server
            .list_rules_tool(Parameters(EmptyInput::default()))
            .await
            .unwrap();
        let _ = server
            .recent_events_tool(Parameters(EventsInput { limit: 5 }))
            .await
            .unwrap();
        let _ = server
            .network_status_tool(Parameters(EmptyInput::default()))
            .await
            .unwrap();
        let _ = server
            .list_prompts_tool(Parameters(EmptyInput::default()))
            .await
            .unwrap();
        let _ = server
            .list_processes_tool(Parameters(EmptyInput::default()))
            .await
            .unwrap();
        let _ = server
            .stats_summary_tool(Parameters(EmptyInput::default()))
            .await
            .unwrap();
        let _ = server_thread.join();
        let _ = std::fs::remove_file(socket);
    }

    #[tokio::test]
    async fn mutating_tool_methods_round_trip_against_mock_daemon() {
        let (socket, server_thread) = spawn_mock(6);
        let server = InterFireMcp::new(socket.to_str().unwrap());
        let _ = server
            .add_rule_tool(Parameters(AddRuleInput {
                confirm: true,
                id: 1,
                executable: "/usr/bin/curl".into(),
                verdict: "allow".into(),
                port: 443,
            }))
            .await
            .unwrap();
        let confirm = ConfirmId {
            confirm: true,
            id: 1,
        };
        let _ = server.remove_rule_tool(Parameters(confirm)).await.unwrap();
        let _ = server
            .enable_rule_tool(Parameters(ConfirmId {
                confirm: true,
                id: 1,
            }))
            .await
            .unwrap();
        let _ = server
            .disable_rule_tool(Parameters(ConfirmId {
                confirm: true,
                id: 1,
            }))
            .await
            .unwrap();
        let _ = server
            .pause_tool(Parameters(ConfirmOnly { confirm: true }))
            .await
            .unwrap();
        let _ = server
            .resume_tool(Parameters(ConfirmOnly { confirm: true }))
            .await
            .unwrap();
        let _ = server_thread.join();
        let _ = std::fs::remove_file(socket);
    }
}
