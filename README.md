# StolasEDR

Lightweight security agent (EDR) for Linux servers. One binary, connected to
the **StolasEDR panel**: alerts by Telegram and e-mail, server overview, and
actions (bans, quarantine, processes, accounts) from the browser. It also
works on its own, without an account, with a local Telegram bot and a daily
report.

**Website:** [stolasedr.com](https://stolasedr.com) ·
**Panel:** [panel.stolasedr.com](https://panel.stolasedr.com) ·
**Plans:** [stolasedr.com](https://stolasedr.com) (the panel, alerts by
e-mail and Telegram, the signed rule feed and the shared blocklist are part
of the subscription).

StolasEDR is a product of **HadesHound**. Formerly MarkaShield; see
[CHANGELOG](CHANGELOG.md) for upgrading an existing install.

> Alert-only by default; automatic response is opt-in (`mode = "protect"`),
> and the panel may only read and ban addresses until you allow more on the
> server (`sudo stolas panel allow standard`).

## What it watches

| Detector | Detects |
|---|---|
| **Persistence** | new or changed SSH `authorized_keys` (all accounts), cron jobs, systemd units and `*.wants` links, sudoers, `/etc/ld.so.preload`, `rc.local`, new accounts and accounts with UID 0 |
| **Processes** | crypto-miners (names, pool arguments, connections to pool ports), executables running from `/tmp`, `/var/tmp`, `/dev/shm` or only from memory (`memfd`, fileless), libraries forced in with `LD_PRELOAD`, packet sniffers, user processes disguised as kernel threads, system service names running from non-system paths |
| **Rootkits** | processes and files hidden from `ps`/`ls` (raw kernel syscalls compared with what libc returns), kernel modules hidden from `lsmod` or known by name (Diamorphine, Reptile, ...), libraries injected into the agent itself, known rootkit and botnet artifacts |
| **Files** | PHP web shells, backdoors, reverse shells, miners, IRC/Mirai-style bots and droppers, in real time (inotify) in web roots and temp directories plus periodic full scans. Built-in pattern rules, YARA (built-in rules and your own `*.yar` files) and hash/IOC lists |
| **Ransomware** | hidden decoy files in data and site directories (reacts within a second), ransom notes, mass appearance of encrypted files; finds the processes encrypting files and, in protect mode, freezes them (SIGSTOP, resumable) |
| **SSH** | brute force per source IP, successful login after failed attempts, every login (optional) |
| **Other services** | password brute force against mail (Postfix, Exim, Dovecot), FTP (vsftpd, ProFTPD, Pure-FTPd), MySQL/MariaDB and PostgreSQL, from journald or their log files |
| **Web (L7)** | HTTP floods per IP, vulnerability scanners and exploit attempts (path traversal, SQL injection, RCE probes), login brute force (`wp-login.php`, `/admin`, `/login`, ...), bursts of 404s, 5xx error spikes, traffic spikes against a learned baseline. nginx, Apache, Caddy and Traefik logs (combined and JSON formats), found automatically |
| **Network** | SYN floods, packet floods, connection floods against a learned baseline, with top sources |

Every alert goes to the system journal, to the local event history (SQLite,
90 days) and, when configured, to Telegram in English or Russian, with
de-duplication of repeated events.

Sites behind Cloudflare or a local reverse proxy are handled: the client
address is taken from the log line (`$http_cf_connecting_ip`,
`$http_x_forwarded_for`) and proxies are never blamed or banned.

## Automatic response (`mode = "protect"`)

| Threat | Response |
|---|---|
| SSH, HTTP login or service brute force, HTTP flood, vulnerability scanner | IP ban in an own nftables table (input and forward, so Docker containers are covered) with kernel-side timeout; repeat offenders get 4× longer bans (1 h → 4 h → 16 h → ... up to 7 days). The table is checked every minute and restored if something flushes it |
| Crypto-miner | process terminated, binary quarantined when outside system directories |
| Critical web shell or dropper | file quarantined (restorable) |
| Ransomware | encrypting processes frozen with SIGSTOP (never system-critical processes); `kill -CONT <pid>` resumes them |

Never banned: loopback, the server's own addresses, trusted proxies,
allowlisted addresses, `protect.never_ban`, and any address with an open SSH
session to the server, so an administrator cannot be locked out.

## Security audit

Over thirty built-in checks with a 0-100 score and concrete fixes: SSH (root
login, password login, empty passwords, key file permissions), firewall,
databases and Docker API open to the internet, Docker socket and `docker`
group, pending security updates, automatic updates, extra UID 0 accounts,
accounts without a password, sudo without password, integrity of system
binaries against package checksums (rootkit detection), unusual SUID
binaries, world-writable files in `/etc`, permissions of `shadow` and other
sensitive files, `ld.so.preload`, ASLR, SYN cookies, `/tmp` noexec, time
sync, AppArmor/SELinux, core dumps, persistent journal. A failed critical
check caps the score at 59.

More checks (nginx, Apache, PHP, MySQL, Redis, PostgreSQL, MongoDB, kernel
parameters, SSH ciphers, mount options, ...) are declarative rule files:
put your own `*.toml` into `/etc/stolasedr/audit.d/`, or get them with the
cloud feed. Runs every 6 hours and alerts when a check that used to pass
starts failing.

## Panel and cloud

With a subscription, the server is connected from the panel (**Connect a
server** gives the install command), or later with
`sudo stolas enroll <token>`. The panel delivers alerts by Telegram and
e-mail with per-user rules and digests, and the StolasEDR cloud adds: signed rule and threat-intelligence updates, a collective
blocklist of addresses attacking many servers, event history in the panel,
and an alert when a server goes silent. The StolasEDR network pool shares
what one customer's servers see with all of them: addresses that attacked
servers of several customers are blocked in advance (protect mode), and
hashes of malware found on several customers' servers are flagged. The name
you give a server in the panel is shown by the agent in its alerts and
`stolas status`.

From the panel you can see a server's processes, users, events and audit
and act on it (ban and unban addresses, and, if you allow it on the
server, kill processes, quarantine or restore files, lock users, install
updates). What the panel may do is decided on the server itself, so even a
compromised cloud cannot take over your servers:

```bash
sudo stolas panel show              # current permissions
sudo stolas panel allow read        # view only
sudo stolas panel allow standard    # plus bans, quarantine, kill, lock/unlock accounts
sudo stolas panel allow full        # everything, incl. deleting accounts and updates
```

The default is view and bans (`[cloud] panel_commands`).

`sudo stolas status` shows the link to the cloud (last heartbeat, the name
in the panel) and the subscription. When a subscription ends, nothing stops
working: after a 5-day grace period the agent only stops receiving new
rules and the shared blocklist, and says so in its status and daily report. Every action is recorded on the
server with the operator's name.

The shared blocklist counts only paid customer accounts older than a week,
and an address needs reports from several of them, so a few bought
accounts cannot get an address blocked everywhere.

Rules are data, never code, and are verified with a key compiled into the
agent. Without enrolment the agent sends nothing; it only downloads the
signed list of releases (`[updates]`). Exactly what is sent:
[`docs/CLOUD_PROTOCOL.md`](docs/CLOUD_PROTOCOL.md).

## API

Everything the bot does is a structured JSON API, used today by the CLI and
the bot and the panel: see [`docs/API.md`](docs/API.md).

## Telegram (without the panel)

For servers that are not connected to the panel, or to control a server from
Telegram directly:

- **Alerts** with severity, server, details and what was done.
- **Daily report**: threats, SSH guessing and top attackers, web traffic,
  server health, the agent's own memory use.
- **Command bot** in the same chat: `/status`, `/server`, `/processes`,
  `/events`, `/users`, `/quarantine`, `/report`, `/scan`, `/audit`, `/bans`. Commands that change
  the server (`/qadd`, `/lock`, `/kill`, `/ban`, ...) need an inline confirmation
  and a PIN; only configured admin user ids are obeyed; every action is
  audited. There is no command that runs arbitrary shell commands.

Telegram delivers a bot's updates to one consumer only: use one bot per server.

## Principles

- **Safe by default.** The default `monitor` mode never kills, deletes or
  blocks anything on its own; `protect` mode is opt-in, per action.
- **Conservative heuristics.** Each signal must be rare on a healthy server.
  Weak signals only count in combination; an allowlist silences what you trust.
- **Small footprint.** Single-threaded async core, a small blocking pool,
  incremental file scans, memory-mapped scanning of large binaries. Typical
  memory use is 20-60 MB; systemd caps it at 192 MB with reduced CPU and IO
  priority. File rules scan at 65-300 MB/s per engine (measured on 590 MB of
  CMS code), so a full scan of a typical site takes seconds.
- **Transparent.** The source is public so you can see exactly what runs as
  root on your server.

## Supported systems

| System | Status |
|---|---|
| Ubuntu 20.04, 22.04, 24.04 | supported, tested |
| Debian 11, 12 | beta: supported, not yet through the full release test |
| AlmaLinux, Rocky Linux, RHEL 8 and 9 | beta: SSH from journald or `/var/log/secure`, binary integrity with `rpm -V`, updates with `dnf` |

`x86_64` and `aarch64`, systemd required. Static binaries, so the glibc
version does not matter.

## Building

Use a recent stable Rust toolchain.

```bash
cargo build --release
```

Without YARA (smaller binary, built-in pattern rules only):

```bash
cargo build --release --no-default-features
```

Static binaries and a distributable archive (runs on every supported Ubuntu
release regardless of glibc):

```bash
sudo apt install build-essential musl-tools
bash packaging/build-dist.sh
```

## Installing

One command (checks the release signature and checksum before installing):

```bash
curl -fsSL https://github.com/hadeshound/StolasEDR/releases/latest/download/get.sh | sudo bash
```

With a cloud subscription, connect the server in the same step (token from
the panel; `STOLASEDR_TOKEN=... sudo -E bash` keeps it out of `ps`):

```bash
curl -fsSL https://github.com/hadeshound/StolasEDR/releases/latest/download/get.sh | sudo bash -s -- --token <token>
```

Installer options: `--lang ru` (language of alerts and the CLI, set before
the server connects), `--panel read|standard|full` (what the panel may do,
see above), `--url <cloud address>`, `--version X.Y.Z`.

Or from a release archive, after checking it yourself:

```bash
openssl dgst -sha256 -verify release.pub -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf stolasedr-*.tar.gz && cd stolasedr-*/
sudo bash install.sh
```

Without the panel, set up Telegram alerts instead:

```bash
sudo stolasedr telegram set
sudo stolasedr telegram pin
```

Remove with `sudo stolasedr-uninstall`: stops the
agent, removes its binaries, firewall table and decoy files, and keeps the
configuration and history unless you add `--purge`. Also disconnect the
server in the panel, or it is reported as silent.

## Updates

The agent checks for new signed releases every 6 hours (`[updates]` in the
configuration):

- `notify` (default): an alert when a new version is out;
  `sudo stolas update` installs it;
- `auto`: installs it by itself;
- `off`: never checks.

Only releases signed with the StolasEDR release key are installed, never a
lower version than the running one. If a new version does not start, the
previous one is restored automatically within 5 minutes and that version is
not installed automatically again. The check is a plain download from
GitHub; nothing about the server is sent. How releases are signed:
[`docs/RELEASING.md`](docs/RELEASING.md).

## Usage

Run `sudo stolasedr` (or the short `sudo stolas`) without arguments for an
interactive menu; `stolasedr --help` lists every command.

```text
stolasedr status                       agent status, memory, detector health
stolasedr server                       CPU, memory, disks, network, TCP states
stolasedr processes [--suspicious]     processes with CPU/memory and risk marks
stolasedr events [-n 20]               recent alerts
stolasedr report                       activity report now (also sent to Telegram)
stolasedr scan                         full file scan now
stolasedr audit                        security audit with score and fixes
stolasedr bans                         blocked addresses
stolasedr ban <ip> [--minutes N]       block an address
stolasedr unban <ip>                   unblock an address
stolasedr check <path>                 check one file against the rules
stolasedr update [--check]             install the latest signed release
stolasedr users [--all]                accounts: login ability, SSH keys, processes
stolasedr users lock|unlock|delete <user>
stolasedr quarantine list|add|restore|delete
stolasedr allow list|path|hash|process|ip|remove
stolasedr rules reload                 recompile YARA rules
stolasedr panel show|allow read|standard|full   what the panel may do here
stolasedr enroll <token> [--url URL]   connect to the panel
stolasedr telegram set|test|disable|pin|admins
stolasedr lang en|ru                   language of alerts, bot and CLI
stolasedr config show|path
stolasedr start|stop|restart
```

Configuration lives in `/etc/stolasedr/config.toml`; see
[`packaging/config.example.toml`](packaging/config.example.toml).
Reload after manual edits with `sudo systemctl reload stolasedr`.

## Files

| Path | Content |
|---|---|
| `/usr/local/bin/stolasedrd`, `/usr/local/bin/stolasedr` | binaries |
| `/usr/local/sbin/stolasedr-uninstall` | removes StolasEDR (`--purge` also deletes configuration and history) |
| `/etc/stolasedr/config.toml` | configuration (0600) |
| `/etc/stolasedr/rules/` | your own YARA rules |
| `/var/lib/stolasedr/allowlist.json` | allowlist |
| `/var/lib/stolasedr/persistence-baseline.json` | persistence baseline |
| `/var/lib/stolasedr/quarantine/` | quarantined files and their index |
| `/var/lib/stolasedr/update/` | previous binaries kept for rollback after a self-update |
| `/run/stolasedr/stolasedr.sock` | control socket (root only) |
| `.0000-stolasedr-decoy.docx` | ransomware decoys in watched directories |

## Development

Run the agent unprivileged against a scratch directory:

```bash
export STOLASEDR_ALLOW_NON_ROOT=1
export STOLASEDR_CONFIG=/tmp/ms/config.toml
export STOLASEDR_SOCKET=/tmp/ms/stolasedr.sock
export STOLASEDR_STATE_DIR=/tmp/ms/state
cargo run -p stolasedrd
# in another terminal, with the same variables:
cargo run -p stolasedr -- status
```

Tests:

```bash
cargo test --workspace                         # unit and robustness tests
STOLAS_YARA_DIR=dir STOLAS_YARA_CORPUS=/usr:/etc   cargo test --release -p stolasedr-core --features yara external_rules -- --nocapture
STOLAS_FP_CORPUS=/path/to/clean/sites   cargo test --release -p stolasedrd clean_sites -- --nocapture
STOLAS_PERF_CORPUS=/path/to/files STOLAS_YARA_DIR=dir   cargo test --release -p stolasedr-core --features yara scan_throughput -- --nocapture
sudo bash tests/e2e/run.sh --i-understand      # disposable server only
```

The first two report every rule hit on clean files (false positives), the
third measures scan speed per engine and rule file, and the last simulates
attacks on a live agent and checks alerts and responses.

Layout:

```text
crates/stolasedr-core   shared library: config, i18n, alerts, Telegram API,
                          IPC, process heuristics, file rules, YARA engine,
                          quarantine, allowlist, accounts, system metrics
crates/stolasedrd       the agent: detectors, daily report, Telegram bot
crates/stolasedr        the CLI (English and Russian)
packaging/                systemd unit, example configuration, installer, scripts
tests/e2e/                end-to-end attack simulation for a test server
docs/                     protocol, API, releasing, tester guide
```

## License

Copyright 2026 HadesHound. [Functional Source License 1.1, Apache 2.0 future
license](LICENSE.md)
(`FSL-1.1-ALv2`). You may use, modify and self-host StolasEDR for any purpose
except offering a competing commercial product. Each release becomes
Apache-2.0 two years after publication.
