//! `InterFire` MCP server over stdio. Talks to `interfired` on its Unix socket.

mod ipc;
mod server;
/// MCP tool bodies and structured envelopes.
pub mod tools;

pub use ipc::SOCKET_ENV;
pub use server::InterFireMcp;
