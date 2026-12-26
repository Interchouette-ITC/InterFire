# CLI JSON schema (`interfire.cli.v1`)

`interfirectl --json` prints one JSON object per command. The same envelope is
the stable machine-readable view of the daemon's `v1` Unix-socket replies.

Default (no `--json`) output is unchanged: the raw `v1 …` frame.

## Envelope

Success:

```json
{
  "schema": "interfire.cli.v1",
  "ok": true,
  "command": "status",
  "data": {}
}
```

Daemon error (`v1 error CODE`):

```json
{
  "schema": "interfire.cli.v1",
  "ok": false,
  "command": "rules.list",
  "error": "unauthorized"
}
```

`command` is a dotted name (`rules.list`, `network.status`, `audit.tail`, …).

## Read commands

| CLI | `command` | `data` |
| --- | --- | --- |
| `ping` | `ping` | `{ "pong": true }` |
| `status` / `traffic status` | `status` | daemon status object |
| `rules list` | `rules.list` | array of rule rows |
| `prompts list` | `prompts.list` | array of prompt rows |
| `dns list` | `dns.list` | array of DNS rows |
| `audit tail [N]` | `audit.tail` | array of `{ "sequence", "message" }` |
| `processes` | `processes` | array of process rows |
| `network status` | `network.status` | `{ "table", "queue", "state", "rule" }` |
| `stats summary` | `stats.summary` | summary counters |
| `stats hosts\|procs\|addrs\|ports\|users` | `stats.*` | array of `{ "key", "hits", "allow", "deny", "prompt" }` |

### Status `data`

| Field | Type | Notes |
| --- | --- | --- |
| `enforcement` | string | `none`, `nfqueue`, `degraded`, or `paused` |
| `observation` | string | `attached` or `degraded` |
| `traffic` | string | `open` or `blocked` |
| `traffic_machine` | string | `open` \| `out` \| `in` \| `all` |
| `traffic_user` | string | same tokens, peer UID |
| `traffic_effective` | string | `open`, `machine:…`, or `user:…` |
| `ipc_version` | number | currently `1` |
| `pid` | number or null | daemon PID when present |
| `rss_kib` | number or null | `VmRSS` KiB when present |
| `cpu_jiffies` | number or null | `utime + stime` when present |

### Rule row

| Field | Type |
| --- | --- |
| `id` | number |
| `executable` | string |
| `verdict` | string (`Allow` / `Deny` / `Prompt` as encoded by the daemon) |
| `port` | number (`0` when the stored rule has no port) |
| `enabled` | boolean (`true` when talking to an older daemon that omitted the field) |

### Prompt row

`id`, `executable`, `destination`, `port`, `protocol`, `remaining_secs`.

### Process row

`pid`, `start_ticks`, `uid`, `executable`, `cmdline`, `verdict`, `ports`.

### DNS row

`hostname`, `ipv4`, `ttl_secs`.

### Network `data`

`table` (string), `queue` (number), `state` (`missing` \| `installed` \| `incomplete`), `rule` (string).

## Mutating commands

`--json` is accepted on mutating commands too. Success `data` is `{ "result": "pong" }`.

Rule enable/disable:

```bash
interfirectl --json rules disable 1
interfirectl --json rules enable 1
```

Disabled rules stay in the store and in `rules list` with `"enabled": false`.
Matching skips disabled rules. Existing rules without an `enabled` key in
`rules.toml` load as enabled.

## Compatibility

The IPC protocol stays `v1`. Rule-list frames gained an optional fifth field
(`enabled` / `disabled`). Clients that only understood four fields must be
updated; InterFire TUI and UI in this tree already parse the new field.
Older daemons that still emit four fields are treated as enabled.
