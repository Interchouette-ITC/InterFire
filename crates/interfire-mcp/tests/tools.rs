//! MCP tool tests against a mock daemon and an unprivileged live daemon.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
        "v1 status" => "v1 status enforcement=none observation=degraded traffic=open traffic_machine=open traffic_user=open traffic_effective=open ipc_version=1 pid=9 rss_kib=10 cpu_jiffies=1\n".into(),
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

struct LiveDaemon {
    child: Child,
    socket: PathBuf,
    dir: PathBuf,
}

impl Drop for LiveDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn interfired_bin() -> PathBuf {
    let mut targets = Vec::new();
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        targets.push(PathBuf::from(target));
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if matches!(
                ancestor.file_name().and_then(|name| name.to_str()),
                Some("debug" | "release")
            ) && let Some(target) = ancestor.parent()
            {
                targets.push(target.to_path_buf());
            }
        }
    }
    targets.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));

    for target in targets {
        for profile in ["debug", "release"] {
            let classic = target.join(profile).join("interfired");
            if classic.is_file() {
                return classic;
            }
            let build_root = target.join(profile).join("build").join("interfire-daemon");
            let Ok(entries) = std::fs::read_dir(build_root) else {
                continue;
            };
            for entry in entries.flatten() {
                let candidate = entry.path().join("out").join("interfired");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    panic!("interfired binary not found; run cargo build -p interfire-daemon first");
}

fn spawn_live_daemon() -> LiveDaemon {
    let dir = std::env::temp_dir().join(format!("interfire-mcp-live-{}", stamp()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("interfired.sock");
    let rules = dir.join("rules.toml");
    let audit = dir.join("audit.log");
    let bin = interfired_bin();
    let log = dir.join("daemon.log");
    let log_file = std::fs::File::create(&log).expect("daemon log");
    let child = Command::new(&bin)
        .arg(format!("--socket={}", socket.display()))
        .arg(format!("--rules={}", rules.display()))
        .arg(format!("--audit={}", audit.display()))
        .arg("--no-ebpf")
        .arg("--no-nfqueue")
        .env("INTERFIRE_ENFORCEMENT_MODE", dir.join("enforcement.mode"))
        .env("INTERFIRE_TRAFFIC_MACHINE", dir.join("traffic.machine"))
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {}: {error}", bin.display()));
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        socket.exists(),
        "daemon did not listen: {}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    LiveDaemon { child, socket, dir }
}

#[test]
fn live_unprivileged_daemon_round_trip() {
    let daemon = spawn_live_daemon();
    let path = daemon.socket.to_str().unwrap();
    let status = structured(tools::status(path));
    assert_eq!(status["command"], "status");
    assert!(
        matches!(
            status["data"]["enforcement"].as_str(),
            Some("none" | "paused")
        ),
        "unexpected enforcement {:?}",
        status["data"]["enforcement"]
    );

    let added = structured(tools::add_rule(
        path,
        true,
        1,
        "/usr/bin/curl",
        "allow",
        443,
    ));
    assert_eq!(added["data"]["result"], "pong");
    let listed = structured(tools::list_rules(path));
    assert_eq!(listed["data"][0]["id"], 1);
    assert_eq!(listed["data"][0]["enabled"], true);

    assert_eq!(
        structured(tools::disable_rule(path, true, 1))["data"]["result"],
        "pong"
    );
    let listed = structured(tools::list_rules(path));
    assert_eq!(listed["data"][0]["enabled"], false);

    let events = structured(tools::recent_events(path, 20));
    let messages: Vec<&str> = events["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["message"].as_str())
        .collect();
    assert!(messages.iter().any(|message| message.contains("rule-add")));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("rule-disable"))
    );

    assert_eq!(
        structured(tools::remove_rule(path, true, 1))["data"]["result"],
        "pong"
    );
}

#[test]
fn server_info_enables_tools() {
    let server = interfire_mcp::InterFireMcp::new("/tmp/interfire.sock");
    let info = rmcp::ServerHandler::get_info(&server);
    assert!(info.capabilities.tools.is_some());
}
