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
