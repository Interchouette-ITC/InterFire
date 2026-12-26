//! One-shot Unix socket client used by MCP tools.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use interfire_proto::{encode_cli_json, parse_error_message};
use serde_json::Value;

/// Environment variable that overrides the daemon socket path.
pub const SOCKET_ENV: &str = "INTERFIRE_SOCKET";

/// Send one `v1` request and return the daemon's first response line.
///
/// # Errors
///
/// Returns I/O failures while connecting or exchanging frames.
pub fn exchange(socket: &str, request: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(socket)?;
    stream.write_all(format!("v1 {request}\n").as_bytes())?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    Ok(response)
}

/// Convert a daemon frame into the JSON `data` object, or an error string.
///
/// # Errors
///
/// Returns a message when the daemon replied with `v1 error` or the frame
/// could not be parsed.
pub fn frame_data(command: &str, frame: &str) -> Result<Value, String> {
    if let Some(error) = parse_error_message(frame) {
        return Err(error);
    }
    let encoded = encode_cli_json(command, frame).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_str(&encoded).map_err(|error| error.to_string())?;
    Ok(value.get("data").cloned().unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_data_reports_daemon_and_parse_errors() {
        assert_eq!(
            frame_data("status", "v1 error unauthorized\n").unwrap_err(),
            "unauthorized"
        );
        assert!(frame_data("status", "not-a-frame\n").is_err());
        let data = frame_data("ping", "v1 pong\n").unwrap();
        assert_eq!(data["pong"], true);
    }
}
