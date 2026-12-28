//! MCP tool tests against a mock daemon.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use interfire_mcp::tools;
use serde_json::Value;

fn stamp() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn structured(result: rmcp::model::CallToolResult) -> Value {
    result.structured_content.expect("structured content")
}

fn spawn_mock(socket: &Path, expected: usize) -> thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket).expect("bind mock");
    thread::spawn(move || {
        for _ in 0..expected {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request = String::new();
            if reader.read_line(&mut request).is_err() {
                continue;
            }
            let reply = mock_reply(request.trim());
            let mut stream = stream;
            let _ = stream.write_all(reply.as_bytes());
        }
    })
}

fn mock_reply(request: &str) -> String {
    match request {
        "v1 ping" => "v1 pong\n".into(),
        "v1 status" => {
            "v1 status enforcement=none observation=degraded traffic=open traffic_machine=open traffic_user=open traffic_effective=open ipc_version=1 pid=9 rss_kib=10 cpu_jiffies=1\n".into()
        }
        "v1 rule-list" => "v1 rules 1|/usr/bin/curl|Allow|443|enabled\n".into(),
        "v1 prompt-list" => "v1 prompts\n".into(),
        "v1 process-list" => "v1 processes\n".into(),
        "v1 network-status" => {
            "v1 network table=interfire queue=4242 state=missing rule=none\n".into()
        }
        "v1 stats-summary" => {
            "v1 stats-summary connections=0 denied=0 uptime_secs=1 rules=1 version=0.1.0 git=test\n"
                .into()
        }
        request if request.starts_with("v1 audit-tail") => {
            "v1 audit-tail 1|connect port=443 attributed=true outcome=allow\n".into()
        }
        "v1 rule-add 2 /usr/bin/ssh deny 22"
        | "v1 rule-delete 1"
        | "v1 rule-enable 1"
        | "v1 rule-disable 1"
        | "v1 pause"
        | "v1 resume" => "v1 pong\n".into(),
        _ => "v1 error malformed_request\n".into(),
    }
}

#[test]
fn read_tools_return_structured_envelopes() {
    let socket = std::env::temp_dir().join(format!("interfire-mcp-mock-{}.sock", stamp()));
    let _ = std::fs::remove_file(&socket);
    let server = spawn_mock(&socket, 8);
    let path = socket.to_str().unwrap();

    let status = structured(tools::status(path));
    assert_eq!(status["schemaVersion"], "interfire.cli.v1");
    assert_eq!(status["command"], "status");
    assert_eq!(status["data"]["enforcement"], "none");

    let rules = structured(tools::list_rules(path));
    assert_eq!(rules["data"][0]["executable"], "/usr/bin/curl");
    assert_eq!(rules["data"][0]["enabled"], true);

    let events = structured(tools::recent_events(path, 5));
    assert_eq!(events["data"][0]["sequence"], 1);

    let network = structured(tools::network_status(path));
    assert_eq!(network["data"]["state"], "missing");

    let ping = structured(tools::ping(path));
    assert_eq!(ping["data"]["pong"], true);

    let prompts = structured(tools::list_prompts(path));
    assert_eq!(
        prompts["data"].as_array().unwrap().as_slice(),
        [] as [serde_json::Value; 0]
    );

    let processes = structured(tools::list_processes(path));
    assert_eq!(
        processes["data"].as_array().unwrap().as_slice(),
        [] as [serde_json::Value; 0]
    );

    let summary = structured(tools::stats_summary(path));
    assert_eq!(summary["data"]["rules"], 1);

    let _ = server.join();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn mutating_tools_require_confirm_and_succeed_when_confirmed() {
    let socket = std::env::temp_dir().join(format!("interfire-mcp-mutate-{}.sock", stamp()));
    let _ = std::fs::remove_file(&socket);
    let server = spawn_mock(&socket, 6);
    let path = socket.to_str().unwrap();

    let refused = structured(tools::add_rule(path, false, 2, "/usr/bin/ssh", "deny", 22));
    assert_eq!(refused["errors"][0]["error_code"], "confirm_required");

    let added = structured(tools::add_rule(path, true, 2, "/usr/bin/ssh", "deny", 22));
    assert_eq!(added["data"]["result"], "pong");
    assert_eq!(
        structured(tools::remove_rule(path, true, 1))["data"]["result"],
        "pong"
    );
    assert_eq!(
        structured(tools::disable_rule(path, true, 1))["data"]["result"],
        "pong"
    );
    assert_eq!(
        structured(tools::enable_rule(path, true, 1))["data"]["result"],
        "pong"
    );
    assert_eq!(
        structured(tools::pause(path, true))["data"]["result"],
        "pong"
    );
    assert_eq!(
        structured(tools::resume(path, true))["data"]["result"],
        "pong"
    );
    assert_eq!(
        structured(tools::pause(path, false))["errors"][0]["error_code"],
        "confirm_required"
    );

    let _ = server.join();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn tool_errors_cover_unreachable_daemon_and_invalid_input() {
    let missing = structured(tools::status("/tmp/interfire-mcp-missing.sock"));
    assert_eq!(missing["errors"][0]["error_code"], "daemon_unreachable");

    let invalid = structured(tools::add_rule("/unused", true, 1, "", "allow", 443));
    assert_eq!(invalid["errors"][0]["error_code"], "invalid_rule");
    let spaced = structured(tools::add_rule(
        "/unused",
        true,
        1,
        "/usr/bin/curl -v",
        "allow",
        443,
    ));
    assert_eq!(spaced["errors"][0]["error_code"], "invalid_rule");

    let socket = std::env::temp_dir().join(format!("interfire-mcp-error-{}.sock", stamp()));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut stream = stream;
        stream.write_all(b"v1 error unauthorized\n").unwrap();
    });
    let rejected = structured(tools::status(socket.to_str().unwrap()));
    assert_eq!(rejected["errors"][0]["error_code"], "unauthorized");
    let _ = server.join();
    let _ = std::fs::remove_file(&socket);

    assert_eq!(
        structured(tools::remove_rule("/unused", false, 1))["errors"][0]["error_code"],
        "confirm_required"
    );
    assert_eq!(
        structured(tools::enable_rule("/unused", false, 1))["errors"][0]["error_code"],
        "confirm_required"
    );
    assert_eq!(
        structured(tools::disable_rule("/unused", false, 1))["errors"][0]["error_code"],
        "confirm_required"
    );
    assert_eq!(
        structured(tools::resume("/unused", false))["errors"][0]["error_code"],
        "confirm_required"
    );
}

#[test]
fn server_info_enables_tools() {
    let server = interfire_mcp::InterFireMcp::new("/tmp/interfire.sock");
    let info = rmcp::ServerHandler::get_info(&server);
    assert!(info.capabilities.tools.is_some());
}
