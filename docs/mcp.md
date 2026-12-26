# InterFire MCP server

`interfire-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io/)
server that lets AI agents inspect and, with explicit confirmation, change
InterFire policy. It talks to `interfired` over the same Unix socket as
`interfirectl`.

Style follows the sibling [`interquota-mcp`](https://github.com/Interchouette-ITC/InterQuota)
crate (`rmcp`, structured tool results). Transport is **stdio**. Local HTTP is
not included in this release.

## Run

```bash
# daemon (non-root smoke)
interfired --socket=/tmp/interfire.sock --no-ebpf --no-nfqueue

# MCP server
interfire-mcp --socket=/tmp/interfire.sock
# or
INTERFIRE_SOCKET=/tmp/interfire.sock interfire-mcp
```

Default socket: `/run/interfire/interfired.sock`.

Example MCP client config (stdio):

```json
{
  "mcpServers": {
    "interfire": {
      "command": "interfire-mcp",
      "args": ["--socket=/run/interfire/interfired.sock"]
    }
  }
}
```

The process that runs `interfire-mcp` must be allowed to connect to the daemon
socket (owner, or group `interfire` on a packaged install). Mutating tools also
need peer credentials that `interfired` accepts for policy changes.

## Tools

Read-only:

| Tool | Purpose |
| --- | --- |
| `ping` | Daemon liveness |
| `status` | Enforcement, observation, traffic, PID/RSS |
| `list_rules` | Durable rules, including `enabled` |
| `recent_events` | Audit tail (`limit`, default 50) |
| `network_status` | Owned nftables table / NFQUEUE state |
| `list_prompts` | Pending connection prompts |
| `list_processes` | Observed processes and recent destinations |
| `stats_summary` | Connection / deny / uptime / rule counters |

Mutating (each requires `confirm: true`; the daemon appends an audit record):

| Tool | Purpose |
| --- | --- |
| `add_rule` | Add a permanent outbound TCP rule (`id`, `executable`, `verdict`, `port`) |
| `remove_rule` | Delete a rule by `id` |
| `enable_rule` | Re-enable a stored rule |
| `disable_rule` | Keep the rule on disk but skip it during matching |
| `pause` | Pause enforcement |
| `resume` | Resume enforcement |

If `confirm` is missing or false, the tool returns `confirm_required` and does
not contact the daemon.

Successful tool results use:

```json
{
  "schemaVersion": "interfire.cli.v1",
  "command": "status",
  "data": {},
  "errors": [],
  "meta": { "runtime": "mcp", "format": "json" }
}
```

`data` matches the CLI JSON schema in [`cli-json.md`](cli-json.md).

## What agents cannot do from MCP

- Answer connection prompts, install/remove nftables, or flip the traffic
  kill-switch. Those stay on `interfirectl` / the TUI / the desktop UI.
- Load eBPF or bind NFQUEUE. Live enforcement still needs root/caps and the
  operator-installed owned table.
- Bypass daemon authorization. MCP is a client; `interfired` still checks Unix
  peer credentials.

## Tests

```bash
cargo test -p interfire-mcp
```

Tests use a mock Unix-socket daemon and, when `interfired` is built, an
unprivileged live daemon (`--no-ebpf --no-nfqueue`). No root is required.
