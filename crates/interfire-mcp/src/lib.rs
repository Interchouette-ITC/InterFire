//! `InterFire` MCP server over stdio. Talks to `interfired` on its Unix socket.

mod ipc;
mod server;
/// MCP tool bodies and structured envelopes.
pub mod tools;

pub use ipc::SOCKET_ENV;
pub use server::InterFireMcp;

/// Serves `InterFire` tools over MCP stdio.
///
/// # Errors
///
/// Returns an error when the MCP transport fails.
pub async fn run_stdio(socket: impl Into<String>) -> Result<(), Box<dyn std::error::Error>> {
    use rmcp::{ServiceExt, transport};
    InterFireMcp::new(socket)
        .serve(transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}
