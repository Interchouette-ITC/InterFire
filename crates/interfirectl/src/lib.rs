//! One-shot `InterFire` CLI: parse argv, talk to the daemon, print text or JSON.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use interfire_proto::{DEFAULT_SOCKET_PATH, encode_cli_json, request_json_command};

/// Parsed CLI invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invocation {
    /// Daemon Unix socket path.
    pub socket: String,
    /// IPC request body after the `v1 ` prefix (`status`, `rule-list`, …).
    pub request: String,
    /// When true, print [`encode_cli_json`] instead of the raw daemon frame.
    pub json: bool,
}

/// Run the CLI from argv (excluding the binary name).
///
/// # Errors
///
/// Returns I/O failures from usage, socket connect, or daemon I/O.
pub fn run(arguments: impl IntoIterator<Item = String>) -> io::Result<()> {
    let Some(invocation) = parse_invocation(arguments) else {
        let _ = usage();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid command",
        ));
    };
    let response = exchange(&invocation.socket, &invocation.request)?;
    if invocation.json {
        let command = request_json_command(&invocation.request);
        let encoded = encode_cli_json(&command, &response)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        println!("{encoded}");
    } else {
        print!("{response}");
    }
    Ok(())
}

/// Parse `--socket=`, `--json`, and the command words.
///
/// Returns `None` when the command is missing or malformed.
#[must_use]
pub fn parse_invocation(arguments: impl IntoIterator<Item = String>) -> Option<Invocation> {
    let mut socket = DEFAULT_SOCKET_PATH.to_owned();
    let mut json = false;
    let mut rest = Vec::new();
    for argument in arguments {
        if let Some(value) = argument.strip_prefix("--socket=") {
            value.clone_into(&mut socket);
        } else if argument == "--json" {
            json = true;
        } else {
            rest.push(argument);
        }
    }
    let request = parse_command(&rest)?;
    Some(Invocation {
        socket,
        request,
        json,
    })
}

fn exchange(socket: &str, request: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(socket)?;
    stream.write_all(format!("v1 {request}\n").as_bytes())?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    Ok(response)
}

fn parse_command(arguments: &[String]) -> Option<String> {
    match arguments {
        [] => Some("status".to_owned()),
        [command] if matches!(command.as_str(), "ping" | "status" | "pause" | "resume") => {
            Some(command.clone())
        }
        [processes] if processes == "processes" => Some("process-list".to_owned()),
        [stats, summary] if stats == "stats" && summary == "summary" => {
            Some("stats-summary".to_owned())
        }
        [stats, kind]
            if stats == "stats"
                && matches!(
                    kind.as_str(),
                    "hosts" | "procs" | "addrs" | "ports" | "users"
                ) =>
        {
            Some(format!("stats-{kind}"))
        }
        [traffic, status] if traffic == "traffic" && status == "status" => {
            Some("status".to_owned())
        }
        [traffic, action, rest @ ..] if traffic == "traffic" => parse_traffic_command(action, rest),
        [rules, list] if rules == "rules" && list == "list" => Some("rule-list".to_owned()),
        [rules, add, id, executable, verdict, port]
            if rules == "rules"
                && add == "add"
                && id.parse::<u64>().is_ok()
                && port.parse::<u16>().is_ok() =>
        {
            Some(format!("rule-add {id} {executable} {verdict} {port}"))
        }
        [rules, delete, id]
            if rules == "rules" && delete == "delete" && id.parse::<u64>().is_ok() =>
        {
            Some(format!("rule-delete {id}"))
        }
        [rules, enable, id]
            if rules == "rules" && enable == "enable" && id.parse::<u64>().is_ok() =>
        {
            Some(format!("rule-enable {id}"))
        }
        [rules, disable, id]
            if rules == "rules" && disable == "disable" && id.parse::<u64>().is_ok() =>
        {
            Some(format!("rule-disable {id}"))
        }
        [prompts, list] if prompts == "prompts" && list == "list" => Some("prompt-list".to_owned()),
        [prompts, answer, id, verdict, scope]
            if prompts == "prompts"
                && answer == "answer"
                && id.parse::<u64>().is_ok()
                && matches!(verdict.as_str(), "allow" | "deny")
                && matches!(scope.as_str(), "once" | "session" | "permanent") =>
        {
            Some(format!("prompt-answer {id} {verdict} {scope}"))
        }
        [dns, list] if dns == "dns" && list == "list" => Some("dns-list".to_owned()),
        [dns, note, hostname, ipv4] if dns == "dns" && note == "note" && !hostname.is_empty() => {
            Some(format!("dns-note {hostname} {ipv4}"))
        }
        [dns, note, hostname, ipv4, ttl]
            if dns == "dns"
                && note == "note"
                && !hostname.is_empty()
                && ttl.parse::<u64>().is_ok() =>
        {
            Some(format!("dns-note {hostname} {ipv4} {ttl}"))
        }
        [audit, tail] if audit == "audit" && tail == "tail" => Some("audit-tail".to_owned()),
        [audit, tail, limit]
            if audit == "audit" && tail == "tail" && limit.parse::<usize>().is_ok() =>
        {
            Some(format!("audit-tail {limit}"))
        }
        [audit, subscribe, id]
            if audit == "audit" && subscribe == "subscribe" && !id.is_empty() =>
        {
            Some(format!("audit-subscribe {id}"))
        }
        [audit, subscribe, id, since]
            if audit == "audit"
                && subscribe == "subscribe"
                && !id.is_empty()
                && since.starts_with("since=") =>
        {
            Some(format!("audit-subscribe {id} {since}"))
        }
        [network, status] if network == "network" && status == "status" => {
            Some("network-status".to_owned())
        }
        [network, install] if network == "network" && install == "install" => {
            Some("network-install".to_owned())
        }
        [network, remove] if network == "network" && remove == "remove" => {
            Some("network-remove".to_owned())
        }
        _ => None,
    }
}

fn parse_traffic_command(action: &str, rest: &[String]) -> Option<String> {
    let mut scope = "user";
    let mut direction = "out";
    for argument in rest {
        if let Some(value) = argument.strip_prefix("--scope=") {
            scope = value;
        } else {
            let value = argument.strip_prefix("--direction=")?;
            direction = value;
        }
    }
    if !matches!(scope, "user" | "machine") {
        return None;
    }
    match action {
        "block" if matches!(direction, "out" | "in" | "all") => {
            Some(format!("traffic-block scope={scope} direction={direction}"))
        }
        "unblock" => Some(format!("traffic-unblock scope={scope}")),
        _ => None,
    }
}

fn usage() -> io::Result<()> {
    eprintln!(
        "usage: interfirectl [--socket=PATH] [--json] <ping|status|pause|resume|processes|stats summary|stats hosts|stats procs|stats addrs|stats ports|stats users|traffic status|traffic block [--scope=user|machine] [--direction=out|in|all]|traffic unblock [--scope=user|machine]|rules …|prompts …|dns …|audit tail [N]|audit subscribe ID [since=N]|network status|network install|network remove>"
    );
    eprintln!(
        "machine traffic requires root (pkexec interfirectl traffic block --scope=machine …)"
    );
    eprintln!(
        "--json prints schema {schema}",
        schema = interfire_proto::CLI_JSON_SCHEMA
    );
    eprintln!("one-shot CLI only; use interfire-tui for interactive browse/answer");
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid command",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn req(values: &[&str]) -> String {
        parse_invocation(args(values)).expect("command").request
    }

    #[test]
    fn parses_json_flag_and_read_commands() {
        let parsed = parse_invocation(args(&["--json", "status"])).expect("status");
        assert!(parsed.json);
        assert_eq!(parsed.request, "status");

        assert_eq!(
            parse_invocation(args(&["rules", "list"]))
                .expect("rules list")
                .request,
            "rule-list"
        );
        assert_eq!(
            parse_invocation(args(&["network", "status"]))
                .expect("network status")
                .request,
            "network-status"
        );
        assert_eq!(
            parse_invocation(args(&["audit", "tail", "5"]))
                .expect("audit tail")
                .request,
            "audit-tail 5"
        );
        assert_eq!(
            parse_invocation(args(&["processes"]))
                .expect("processes")
                .request,
            "process-list"
        );
        assert_eq!(
            parse_invocation(args(&["stats", "summary"]))
                .expect("stats summary")
                .request,
            "stats-summary"
        );
        assert_eq!(
            parse_invocation(args(&["rules", "disable", "3"]))
                .expect("rules disable")
                .request,
            "rule-disable 3"
        );
        assert!(parse_invocation(args(&["nope"])).is_none());
    }

    #[test]
    fn parses_remaining_commands_and_rejects_bad_traffic() {
        assert_eq!(req(&[]), "status");
        assert_eq!(req(&["ping"]), "ping");
        assert_eq!(req(&["pause"]), "pause");
        assert_eq!(req(&["resume"]), "resume");
        assert_eq!(req(&["stats", "hosts"]), "stats-hosts");
        assert_eq!(req(&["traffic", "status"]), "status");
        assert_eq!(
            req(&["traffic", "block", "--scope=machine", "--direction=all"]),
            "traffic-block scope=machine direction=all"
        );
        assert_eq!(
            req(&["traffic", "unblock", "--scope=user"]),
            "traffic-unblock scope=user"
        );
        assert!(parse_invocation(args(&["traffic", "block", "--scope=nope"])).is_none());
        assert!(parse_invocation(args(&["traffic", "wave"])).is_none());
        assert_eq!(
            req(&["rules", "add", "1", "/bin/curl", "allow", "443"]),
            "rule-add 1 /bin/curl allow 443"
        );
        assert_eq!(req(&["rules", "delete", "1"]), "rule-delete 1");
        assert_eq!(req(&["rules", "enable", "1"]), "rule-enable 1");
        assert_eq!(req(&["prompts", "list"]), "prompt-list");
        assert_eq!(
            req(&["prompts", "answer", "1", "allow", "once"]),
            "prompt-answer 1 allow once"
        );
        assert_eq!(req(&["dns", "list"]), "dns-list");
        assert_eq!(
            req(&["dns", "note", "example.test", "203.0.113.1"]),
            "dns-note example.test 203.0.113.1"
        );
        assert_eq!(
            req(&["dns", "note", "example.test", "203.0.113.1", "30"]),
            "dns-note example.test 203.0.113.1 30"
        );
        assert_eq!(req(&["audit", "tail"]), "audit-tail");
        assert_eq!(req(&["audit", "subscribe", "ui"]), "audit-subscribe ui");
        assert_eq!(
            req(&["audit", "subscribe", "ui", "since=3"]),
            "audit-subscribe ui since=3"
        );
        assert_eq!(req(&["network", "install"]), "network-install");
        assert_eq!(req(&["network", "remove"]), "network-remove");
        let parsed = parse_invocation(args(&["--socket=/tmp/x.sock", "status"])).unwrap();
        assert_eq!(parsed.socket, "/tmp/x.sock");
    }

    #[test]
    fn run_prints_text_and_json_and_rejects_bad_commands() {
        assert!(run(args(&["nope"])).is_err());

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let socket = std::env::temp_dir().join(format!("interfirectl-run-{stamp}.sock"));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut stream = stream;
                stream.write_all(b"v1 pong\n").unwrap();
            }
        });
        run(args(&[&format!("--socket={}", socket.display()), "ping"])).unwrap();
        run(args(&[
            &format!("--socket={}", socket.display()),
            "--json",
            "ping",
        ]))
        .unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_file(&socket);

        let bad = std::env::temp_dir().join(format!("interfirectl-bad-{stamp}.sock"));
        let _ = std::fs::remove_file(&bad);
        let listener = UnixListener::bind(&bad).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut stream = stream;
            stream.write_all(b"v1 not-pong\n").unwrap();
        });
        assert!(
            run(args(&[
                &format!("--socket={}", bad.display()),
                "--json",
                "ping",
            ]))
            .is_err()
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(bad);
    }

    #[test]
    fn json_status_against_mock_daemon() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let socket = std::env::temp_dir().join(format!("interfirectl-json-{stamp}.sock"));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            assert_eq!(request, "v1 status\n");
            let mut stream = stream;
            stream
                .write_all(
                    b"v1 status enforcement=none observation=degraded traffic=open traffic_machine=open traffic_user=open traffic_effective=open ipc_version=1 pid=7 rss_kib=100 cpu_jiffies=3\n",
                )
                .unwrap();
        });

        let invocation = parse_invocation(args(&[
            &format!("--socket={}", socket.display()),
            "--json",
            "status",
        ]))
        .expect("json status");
        let response = exchange(&invocation.socket, &invocation.request).unwrap();
        let json = encode_cli_json("status", &response).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema"], "interfire.cli.v1");
        assert_eq!(value["ok"], true);
        assert_eq!(value["data"]["enforcement"], "none");
        server.join().unwrap();
        let _ = std::fs::remove_file(socket);
    }
}
