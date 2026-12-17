# Cloud protocol

How the agent talks to the StolasEDR cloud (subscription). The agent side is
open source and lives in this repository; the cloud service is operated by
HadesHound. Everything the agent sends is described here.

The cloud is optional: without enrolment the agent works standalone with the
built-in rules, exactly as before.

## Principles

- **Data, never code.** The cloud delivers YARA rules, threat-intelligence
  lists (IP addresses, domains, hashes) and declarative audit checks. It
  never delivers scripts, binaries or plugins. New code arrives only as a
  new, signed release of the agent, with source in this repository.
- **Everything delivered is signed.** The feed is signed with an Ed25519 key
  kept offline; its public key is compiled into the agent. A compromised
  download server cannot push rules the agent would accept.
- **No kill switch.** When a subscription ends, the agent keeps working with
  the last feed it verified. Updates stop; protection does not. The agent
  shows the subscription state in `stolas status` and in the daily report.
- **No file contents leave the server.** Events carry titles, paths, hashes
  and addresses, never file contents.

## Enrolment

```text
sudo stolas enroll <token> [--url https://api.stolasedr.com]
```

Without `--url` the agent uses `[cloud] url`, or the StolasEDR cloud
(`https://api.stolasedr.com`) when none is set; the address is saved to the
configuration. Before enrolment the agent never contacts the cloud.

1. The token is a one-time code created in the panel (valid 24 h).
2. The agent generates an Ed25519 key pair; the private key is stored in
   `/var/lib/stolasedr/cloud.key` (0600) and never leaves the server.
3. `POST /v1/enroll` with `{token, public_key, hostname, os, arch,
   agent_version}` returns `{server_id, plan, watcher_id}`, written to
   `[account]` in the configuration; the agent then reloads.

## Request signing

Every later request carries:

| Header | Value |
|---|---|
| `X-Stolas-Server` | `server_id` |
| `X-Stolas-Time` | Unix time, seconds; rejected if more than 300 s off |
| `X-Stolas-Signature` | base64 Ed25519 signature of `METHOD\nPATH\nTIME\nhex(sha256(body))` |

## Endpoints

| Method and path | Body | Answer |
|---|---|---|
| `POST /v1/heartbeat` | status summary: version, uptime, mode, memory, detector health, security score, active bans | `{feed_version, blocklist_version, hashes_version, name, commands, poll_secs, subscription, active_until, grace_until}` |
| `POST /v1/events` | `{events: [...]}`, up to 500 per call, same shape as the `events` API method | `{accepted}` |
| `GET /v1/feed/manifest` | — | signed manifest (below) |
| `GET /v1/feed/file/<version>/<name>` | — | one feed file |
| `GET /v1/intel/blocklist` | — | addresses that attacked servers of several customers recently, with expiry |
| `GET /v1/intel/hashes` | — | sha256 of files judged malicious on servers of several customers |
| `GET /v1/commands` | — | `{commands: [{id, request, operator, expires_at}], poll_secs}`: panel commands for this server, each delivered once |
| `POST /v1/commands/result` | `{id, ok, response}` | `{stored}` |

`name` in the heartbeat answer is the name the owner gave the server in the
admin panel: absent means no change, `null` clears it, a string sets it
(control characters removed, at most 64 characters). The agent keeps it in
`/var/lib/stolasedr/panel-name`, never in the configuration file, and shows
it as `Name (hostname)` in alerts, reports and `stolas status`.

Heartbeat every 5 minutes (jittered). When a server misses heartbeats for 15
minutes, the cloud alerts its watchers: an attacker with root can stop the
agent, but cannot stop it from going silent.

Events are not lost while the cloud is unreachable: they stay in the local
history, and the agent keeps a cursor (`/var/lib/stolasedr/cloud.cursor`,
the id of the last event accepted) and resumes from it. After enrolment it
starts from the newest event; old history is not uploaded.

Paid endpoints (feed, blocklist, hash pool, panel commands) answer `402`
without a subscription; heartbeats and events always work, so watchers are
alerted about a silent server either way.

The heartbeat answer carries the subscription:

| `subscription` | Meaning | Cloud serves updates |
|---|---|---|
| `active` | paid until `active_until` | yes |
| `grace` | expired less than `GRACE_DAYS` (5) ago; renew before `grace_until` | yes |
| `expired` | expired; nothing new since `grace_until` | no |
| `none` | the account never had one | no |

`active_until` and `grace_until` are Unix times. The agent shows the state
in `stolas status` ("Subscription: expired; rules and the blocklist are not
updated since 2026-12-05 (protection keeps working)"), in the daily report
when it is not `active`, and in the API status (`cloud.subscription`). The
server limit of an account is `accounts.server_limit` only: the panel sets
it to the servers of the plan plus paid extra servers, and a raised limit
lets the next server enrol at once.

### The StolasEDR network pool

```json
{"version": 493000, "entries": [{"ip": "203.0.113.5", "servers": 4, "kinds": ["ssh_brute_force", "http_scanner"], "expires_at": "2026-12-03T10:00:00Z"}]}
```

An address is listed when servers of at least three different **trusted**
customer accounts reported it in the last 24 hours
(`BLOCKLIST_MIN_ACCOUNTS`). Trusted means paid now (the grace period does
not count) and older than `BLOCKLIST_MIN_ACCOUNT_AGE_DAYS` (7): a few cheap
or freshly bought accounts cannot put an address into everybody's
firewall. The owner can take any address or hash out of the pools for the
whole network with one request (`POST /admin/blocklist/never`); the pools
are rebuilt at once with a new version, so agents drop it at their next
heartbeat. Only
attacks that need a completed TCP handshake count (SSH, HTTP and service
brute force, vulnerability scanners, HTTP floods); packet floods are not pooled,
because their source addresses can be spoofed. Private, CGNAT and ULA
addresses are never pooled.

The agent applies the pool only in protect mode with
`[cloud] use_blocklist = true`: at most 5000 entries, never longer than
7 days, never against the addresses it would refuse to ban itself
(loopback, own addresses, trusted proxies, allowlist, `protect.never_ban`,
open SSH sessions). The pool lives in its own nftables sets (`pool4`,
`pool6`), replaced in one transaction on each update, separately from the
agent's own bans. Alerts about a pooled address say how many servers of the
network it attacked.

```json
{"version": 17, "entries": [{"sha256": "…", "accounts": 3, "kinds": ["web_shell"]}]}
```

The hash pool holds sha256 of files that agents of at least three trusted
accounts (same rule) judged critical (web shells, malicious files, miners) in the last 30 days.
It is unsigned, so a match only raises an alert (rule `community-pool`); it
never quarantines a file on its own. Signed feed lists and local lists take
precedence.

## Commands from the panel

The panel manages a server through the same agent API as the CLI and the
Telegram bot ([`docs/API.md`](API.md)). The cloud queues a request
(`{"method": "ban_ip", "params": {"ip": "203.0.113.5"}}`) with the name of
the operator; the heartbeat answer says how many are waiting
(`commands`); the agent takes them with `GET /v1/commands`, runs them and
sends back the API response.

**What the panel may do is decided on the server**, in its configuration,
not in the cloud:

```toml
[cloud]
# "read" = every read-only method (status, processes, users, events, audit, ...)
panel_commands = ["read", "ban_ip", "unban_ip"]   # the default
```

Action methods must be listed by name: `quarantine_add`,
`quarantine_restore`, `quarantine_delete`, `allow_add`, `allow_remove`,
`lock_user`, `unlock_user`, `delete_user`, `kill_process`, `ban_ip`,
`unban_ip`, `update_install`. The default allows only bans, which expire
and never touch the administrator's own addresses: whoever took over the
cloud could not delete users, quarantine system files, allowlist malware
or push an update to the servers. On the server,
`sudo stolas panel allow read|standard|full` sets a named list
(`standard`: bans, quarantine, `kill_process`, `lock_user`, `unlock_user`;
`full`: every action) and `sudo stolas panel show` prints it. A request that
is not allowed is answered with an error and never run.

Refusals carry a machine-readable `code` next to the message:

```json
{"type":"error","data":{"message":"kill_process is not allowed from the panel on this server. On the server run `sudo stolas panel allow standard` ...","code":"not_allowed"}}
```

| `code` | Meaning |
|---|---|
| `not_allowed` | the method is not in `[cloud] panel_commands`; the message names the command that allows it |
| `invalid` | unknown method or bad parameters |
| `expired` | the command waited in the queue longer than 15 minutes |
| `too_large` | the answer exceeded 512 KB |

Errors from the method itself (for example, a file that does not exist)
have no `code`. The heartbeat status lists the current permissions in
`panel_commands`, so the panel can grey out what is not allowed. Every action is recorded in the
server's own event history with `panel:<operator>` as its origin.

Commands expire after 15 minutes if the agent did not pick them up. While
someone works with a server in the panel (a command in the last 10
minutes) the heartbeat answer carries `poll_secs` (15): the agent then
polls for commands every 15 seconds instead of waiting for the next
heartbeat, and stops when the cloud no longer asks for it. Answers larger
than 512 KB are refused rather than truncated.

## Feed manifest

```json
{
  "version": 42,
  "created": "2026-12-02T10:00:00Z",
  "min_agent": "0.4.0",
  "files": [
    {"name": "yara/webshells.yar", "sha256": "…", "size": 12345},
    {"name": "ioc/ip.txt", "sha256": "…", "size": 678},
    {"name": "audit/web.toml", "sha256": "…", "size": 910}
  ]
}
```

`GET /v1/feed/manifest` returns `{"manifest": "<json text>", "signature":
"<base64 ed25519 over the json text>"}`. The agent:

1. verifies the signature with the compiled-in public key;
2. refuses a version lower than or equal to the installed one (no rollback);
3. downloads each file and checks its sha256 against the manifest;
4. unpacks into `feed.new`, compiles the rules, and swaps it in; the previous
   feed stays in `feed.old`, and if the new rules fail to load the agent
   rolls back to it.

Only three kinds of files are accepted: `yara/*` (YARA rules), `ioc/*`
(lists of addresses, domains and sha256 hashes) and `audit/*` (declarative
audit checks: regular expressions over configuration files and fixed
command outputs, sysctl values, file modes, service states). File names are
plain names in one of these directories; anything else is refused even when
signed.

The installed feed lives in `/var/lib/stolasedr/feed/` and is readable by
root: you can always see which rules run on your server.

## What is sent, in one list

- server identity: `server_id`, hostname, OS, architecture, agent version;
- heartbeat status (as in `stolas status`);
- alerts and their fields (paths, hashes, process names, IP addresses);
- addresses of attackers, for collective blocking (can be disabled with
  `[cloud] share_attackers = false`);
- answers to panel requests, only when the panel asks and only for the
  methods `[cloud] panel_commands` allows: for example the process list
  (with command lines) or the user list when someone opens them in the
  panel.

Not sent: file contents, environment variables, command output, passwords,
keys, the configuration file.
