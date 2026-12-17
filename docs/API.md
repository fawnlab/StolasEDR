# StolasEDR agent API

Everything the Telegram bot can do is an API call with structured JSON in
and out. The CLI uses it over the local control socket, the bot calls it
in-process, and the admin panel will call it over the agent's outbound
connection to the StolasEDR backend. Clients render the data themselves.

Source of truth: `crates/stolasedr-core/src/api.rs` (types) and
`crates/stolasedrd/src/api.rs` (execution).

## Transport

### Local control socket (available now)

`/run/stolasedr/stolasedr.sock`, root only. One JSON document per line, one
response per request:

```json
→ {"cmd":"api","request":{"method":"status"}}
← {"type":"api","response":{"type":"status","data":{ ... }}}
```

```bash
echo '{"cmd":"api","request":{"method":"audit"}}' | sudo socat - UNIX-CONNECT:/run/stolasedr/stolasedr.sock
```

### Cloud connection (v0.4)

The agent connects outbound only, over HTTPS, with requests signed by its
own Ed25519 key: heartbeats, events, the signed rule feed and the collective
blocklist. No inbound port is opened on the customer's server. See
[`CLOUD_PROTOCOL.md`](CLOUD_PROTOCOL.md).

Remote actions from the panel are not part of v0.4. When they come, they will
use the same `request` / `response` objects, must be confirmed by the
operator (2FA) and signed by the backend; the agent will reject unsigned
actions.

## Message format

Request: `{"method": "<name>", "params": { ... }}`. `params` may be omitted
for methods without parameters. Panel commands
also accept `{}` or `null` for them.

Response: `{"type": "<name>", "data": ...}`. Every method can also return
`{"type":"error","data":{"message":"..."}}`.

## Read-only methods

| Method | Params | Response `type` | Data |
|---|---|---|---|
| `status` | — | `status` | agent status: version, uptime, mode, `hostname`, `display_name` ("Name (hostname)" when named in the panel), `panel_name`, `account` (`plan`, `server_id`, `watcher_id`, `server_limit`, `watcher_limit`), `protect_active`, `active_bans`, `security_score`, `cloud` (`url`, `last_contact` of the last successful heartbeat, `last_error`), `panel_commands`, `memory_rss_kb`, `yara_rules`, alert counters, `detectors[]` (`name`, `enabled`, `last_run`, `detail`) |
| `server` | — | `server` | `hostname`, `cpu_percent`, `cores`, `load[3]`, `memory_total_kb`, `memory_used_kb`, `swap_*`, `disks[]` (`mount`, `fs_type`, `total_bytes`, `used_bytes`), `uptime_secs`, `tcp` (`established`, `listen`, `time_wait`, `syn_recv`) |
| `processes` | `suspicious_only` (bool, default false), `limit` (default 25) | `processes` | rows: `pid`, `ppid`, `uid`, `user`, `name`, `exe`, `exe_deleted`, `cmdline`, `cpu_percent`, `rss_kb`, `risks[]` (`miner_cmdline`, `miner_name`, `temp_exe`, `kthread_mimic`, `daemon_mimic`, `deleted_exe`, `pool_connection`, `reverse_shell`, `fileless_exe`, `ld_preload`, `packet_sniffer`); suspicious first |
| `events` | `limit` (default 25, max 500), `before_id` (page backwards), `min_severity` (`info`/`warning`/`critical`) | `events` | newest first: `id`, `timestamp`, `severity`, `kind`, `title`, `fields[[label, value]]` |
| `users` | `include_system` (bool) | `users` | `name`, `uid`, `home`, `shell`, `system`, `locked`, `has_password`, `can_log_in`, `ssh_keys`, `processes` |
| `quarantine` | — | `quarantine` | `id`, `original_path`, `sha256`, `size`, `mode`, `uid`, `gid`, `reason`, `quarantined_at` |
| `allowlist` | — | `allowlist` | `paths[]`, `hashes[]`, `processes[]`, `ips[]` |
| `bans` | — | `bans` | active bans: `ip`, `reason`, `source` (`ssh`, `http`, `manual`), `created_at`, `expires_at` |
| `report` | — | `report` | activity since the period start: `critical`, `warnings`, `threats[[title, count]]`, `ssh_failures`, `ssh_top_ips`, `http_requests`, `http_top_ips`, `files_scanned`, `quarantined`, `bans`, `security_score`, `html` (Telegram rendering) |
| `audit` | — | `audit` | runs the audit now: `score` (0-100), `grade` (A-F), `generated_at`, `checks[]` (`id`, `status` pass/warn/fail/info, `weight` low/medium/high/critical, `title`, `detail`, `recommendation`) |
| `scan` | — | `done` | starts a full file scan; findings arrive as events |
| `update_check` | — | `update` | `current`, `latest` (newest signed release for this architecture, or null), `available`, `mode` (`off`/`notify`/`auto`), `error` |

## Actions

Change the server. Interactive clients must confirm them (Telegram: button
plus PIN). Every action, successful or not, is recorded as an event of kind
`telegram_action` with the command, the origin and the result.

| Method | Params | Notes |
|---|---|---|
| `quarantine_add` | `path` | regular files only, symlinks refused |
| `quarantine_restore` | `id`, `allowlist` (bool) | restores owner and mode; optional allowlisting of the hash |
| `quarantine_delete` | `id` | permanent |
| `allow_add` | `kind` (`path`/`hash`/`process`/`ip`), `value` | validated |
| `allow_remove` | `value` | |
| `lock_user` | `user` | locks password and expires the account (blocks SSH keys too), kills its processes; root and system accounts refused |
| `unlock_user` | `user` | |
| `delete_user` | `user`, `remove_home` (bool) | home kept by default |
| `kill_process` | `pid` | SIGTERM, then SIGKILL after 3 s; PID 1, kernel threads and the agent refused |
| `ban_ip` | `ip`, `minutes` (optional) | nftables; refused for loopback, own addresses, trusted proxies, allowlisted, `protect.never_ban`, and any address with an open SSH session |
| `unban_ip` | `ip` | |
| `update_install` | — | installs the newest signed release; the agent restarts and restores the previous version by itself if the new one does not start |

Success: `{"type":"done","data":{"message":"..."}}`.

## Origins

Actions record who asked: `cli`, `telegram:<user id>`, `panel:<operator>`.

The panel reaches the agent through the cloud (`docs/CLOUD_PROTOCOL.md`,
"Commands from the panel") and may only use the methods listed in the
server's `[cloud] panel_commands` (default: every read-only method,
`ban_ip`, `unban_ip`).

## Examples

```json
{"method":"ban_ip","params":{"ip":"203.0.113.9","minutes":60}}
{"type":"done","data":{"message":"203.0.113.9 blocked for 60 min"}}

{"method":"ban_ip","params":{"ip":"104.22.56.165"}}
{"type":"error","data":{"message":"trusted reverse proxy"}}

{"method":"events","params":{"limit":2,"min_severity":"critical"}}
{"type":"events","data":[{"id":41,"timestamp":"2026-11-26T18:41:02Z","severity":"critical","kind":"web_shell","title":"Possible web shell","fields":[["File","/var/www/site/up.php"],["Score","20"]]}]}
```

## Accounts, plans and watchers

The panel models three entities; the agent already carries the fields so a
server can be linked without a new release:

| Entity | Meaning |
|---|---|
| **server** | one installed agent, identified by `server_id` |
| **watcher** | a panel user who receives alerts and manages servers, identified by `watcher_id` |
| **plan** | what the account bought: `solo` (1 server), `pack` (5 servers), `flock` (15 servers, up to 3 watchers), `custom` (individual limits) |

They live in the `[account]` section of the configuration and are reported
by `status` as `account`. The plan is informational: the agent never reduces
protection based on it. Billing is handled by the panel, not by the agent.
