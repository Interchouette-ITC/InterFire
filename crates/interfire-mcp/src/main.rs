//! `InterFire` MCP binary (stdio).

use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = socket_from_args(env::args().skip(1));
    run_stdio(socket).await
}

async fn run_stdio(socket: String) -> Result<(), Box<dyn std::error::Error>> {
    use rmcp::{ServiceExt, transport};
    interfire_mcp::InterFireMcp::new(socket)
        .serve(transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

fn socket_from_args(arguments: impl IntoIterator<Item = String>) -> String {
    let mut socket = env::var("INTERFIRE_SOCKET")
        .unwrap_or_else(|_| interfire_proto::DEFAULT_SOCKET_PATH.to_owned());
    for argument in arguments {
        if let Some(value) = argument.strip_prefix("--socket=") {
            value.clone_into(&mut socket);
        }
    }
    socket
}
