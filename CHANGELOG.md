# Changelog

## 1.0.0

First stable release: the agent, the StolasEDR cloud and the panel work
together. Servers connect from the panel with one command, alerts reach
people by Telegram and e-mail from the panel, and the panel can run actions
on a server within what that server allows. Includes everything listed under
0.4.0 below (never released on its own).

### Panel and cloud

- `stolas panel allow read|standard|full` and `stolas panel show`: what the
  panel may do on this server, without editing the configuration by hand.
  `get.sh --panel standard` sets it during installation.
- Refusals of panel commands carry a machine-readable `code` (`not_allowed`,
  `invalid`, `expired`, `too_large`); `not_allowed` tells the exact command
  that allows the action.
- `stolas status` shows the cloud link (last heartbeat, name in the panel,
  or the error) and the panel permissions; both are in the API status too
  (`cloud`, `panel_commands`).
- Connected servers no longer warn that Telegram is off: alerts are
  delivered by the panel, the local bot is optional.
- `get.sh --lang ru` sets the language of alerts before the server connects.
- `stolasedr-uninstall` reminds to disconnect the server in the panel.
- Subscription state from the cloud (`active`, `grace`, `expired`, `none`)
  in `stolas status`, the API status and the daily report. After it ends,
  the cloud keeps serving updates for a 5-day grace period; the agent never
  stops protecting, it only stops getting updates.
- Without Telegram the daily report is kept in the event history, so it
  reaches the panel (`daily_report` events).
- Shared network pool: only paid accounts older than 7 days count, and an
  address or hash needs three of them (was two accounts of any kind). The
  owner can take an entry out of the pools for the whole network at once.
- The server limit of an account comes only from the account (plan plus
  extra servers set in the panel); no built-in fallback per plan.

### Releases

- The release workflow refuses to build while the release or feed public
  key is a placeholder or invalid, or while `get.sh` and the agent hold
  different release keys (`packaging/check-release-key.sh`).
- `get.sh` checks its key with openssl instead of looking for a marker.
- `packaging/set-repository.sh Owner/repo` moves every link to a new
  repository address.

## 0.4.0 (not released separately)

### Detection

- Real-time file monitoring (inotify) of web roots and temp directories:
  a dropped web shell is caught within a second, not at the next scan
  (`[webshells] realtime`, `max_watches`). Periodic full scans remain.
- Ransomware decoys are watched with inotify; the encrypting processes are
  identified by their write rate and working directory.
- New detector for password brute force against mail (Postfix, Exim,
  Dovecot), FTP (vsftpd, ProFTPD, Pure-FTPd), MySQL/MariaDB and PostgreSQL
  (`[services]`), alert `service_brute_force`.
- Web: login brute force (`wp-login.php`, `xmlrpc.php`, `/admin`, `/login`,
  ...; alert `http_brute_force`), exploit attempts (path traversal, SQL
  injection, RCE probes), many more scanner paths; Caddy, Traefik and nginx
  JSON logs; access logs are found automatically (`[http] auto_discover`).
- Hash and IOC lists (sha256, IP addresses, domains) checked by the file
  scanner.

- Rootkit hunt (`[rootkit]`, alert `rootkit`): processes and files hidden
  from libc but visible to raw syscalls, hidden or known rootkit kernel
  modules, libraries injected into the agent, known malware artifacts.
- Processes running from memory only (`memfd`), foreign `LD_PRELOAD`
  libraries and packet sniffers (raw sockets) are reported.
- Cloud feed: YARA rules for web shells (Godzilla, Behinder, Weevely, image
  polyglots, `.htaccess` tricks, JSP and Python backdoors, spam mailers),
  Linux malware (XorDDoS, Gafgyt, Tsunami, BPFDoor, kernel and preload
  rootkits, SSH key implants, cryptojacking scripts, C2 implants, tunnels,
  credential stealers) and miners.

- False positives measured on 101k files of clean CMS releases (WordPress
  and 28 popular plugins and themes, Drupal, Joomla, Bitrix, Nextcloud,
  Matomo, phpMyAdmin, OpenCart, 50 Composer packages) and 77k system files:
  none left. Fixed on the way: execution functions matched inside longer
  names and method calls (`doubleval(`, `->exec(`, `OperatingSystem(`),
  request data taken for a callback, and weak indicators adding up in large
  bundled files (they now count only in files up to 256 KB).

- Built-in file patterns are about 300 times faster (0.6 MB/s to ~200 MB/s,
  same matches): measured on the same 590 MB corpus, where built-in YARA
  rules scan at ~170 MB/s and the feed rules at 65-320 MB/s per file.

### StolasEDR network

- Network pool: addresses that attacked servers of at least two customers
  are banned in advance in protect mode (own nftables sets, replaced
  atomically, expire on their own); alerts say how many servers of the
  network an address attacked.
- Hash pool: files judged malicious on several customers' servers raise an
  alert (never quarantine on their own).
- The name given to a server in the admin panel is shown as
  `Name (hostname)` in alerts, reports and `stolas status`.

### Admin panel

- Commands from the panel: any agent API request (process and user lists,
  audit, bans, quarantine, updates, ...) queued in the cloud and run by the
  agent through the same API as the CLI; answers go back to the panel.
  The server decides what the panel may do (`[cloud] panel_commands`,
  default: read-only and bans), so a compromised cloud cannot widen it.
  Fast polling (15 s) while someone works with the server in the panel.

### Installation and updates

- One-command install: `curl -fsSL .../get.sh | sudo bash`, optionally with
  `--token` to connect to the cloud. The release signature (ECDSA P-256,
  checked with openssl) and the archive checksum are verified before
  anything is installed.
- Signed releases: CI builds static x86_64 and aarch64 archives as a draft
  with build provenance; the owner signs `SHA256SUMS` offline and publishes
  (`docs/RELEASING.md`).
- Self-update (`[updates] mode = notify | auto | off`, `sudo stolas update`,
  API `update_check` / `update_install`): only signed, newer releases; the
  previous version is restored automatically if the new one does not start.
- `stolasedr-uninstall` is installed with the agent and also removes the
  firewall table.
- AlmaLinux, Rocky Linux and RHEL 8-9: SSH from `/var/log/secure`, binary
  integrity with `rpm -V`, security updates and `dnf-automatic` in the
  audit.

### Project

- `SECURITY.md`; `cargo deny` (RustSec advisories, licenses, sources) and
  shellcheck in CI, advisories also weekly.
- End-to-end test script for disposable servers (`tests/e2e/run.sh`).

### Response (protect mode)

- Encrypting processes are frozen with SIGSTOP
  (`[protect] suspend_ransomware`); system-critical processes never are.
  Resume with `kill -CONT <pid>`.
- Bans for service brute force (`[protect] ban_service_bruteforce`).
- The nftables table now also filters the `forward` chain (Docker), and is
  checked every minute and restored with all active bans if flushed.

### Fixes

- Starting a second `stolasedrd` (for example by hand while the service
  runs) no longer rebuilds the nftables table and drops the running agent's
  bans: the control socket is claimed first. `stolasedrd --version` and
  `--help` work instead of starting an agent.
- System processes are protected from suspension by their binary, not their
  name: malware calling itself `sshd` is no longer exempt.
- PostgreSQL brute force is attributed with `log_connections = on` even
  when `log_line_prefix` has no address (matched by backend PID).

### Security audit

- New built-in checks: unusual SUID binaries, world-writable files in
  `/etc`, permissions of sensitive files and SSH keys, Docker socket and
  `docker` group, time sync, AppArmor/SELinux, core dumps of SUID programs,
  persistent journal.
- Declarative audit rules (`/etc/stolasedr/audit.d/*.toml`): regular
  expressions over configuration files and fixed command outputs, sysctl
  values, file modes, service states. Data, never code.
- Scoring: a failed critical check caps the score at 59; small check sets
  no longer inflate the score.

### Notifications

- `http_brute_force` and `service_brute_force` go to the daily digest by
  default instead of one message per attack, like SSH brute force; testers
  asked for less noise. Delivery per alert kind (`instant`, `digest`,
  `report`, `off`) is set in `[alerts.delivery]` or with `stolas alerts`;
  the digest period with `[alerts] digest_interval_mins`.

### Cloud (optional)

- `stolas enroll <token> [--url ...]` connects the agent to the StolasEDR
  cloud: heartbeats, event upload, signed rule feed, collective blocklist.
  See [`docs/CLOUD_PROTOCOL.md`](docs/CLOUD_PROTOCOL.md). Nothing is sent
  without enrolment.
- `[updates]` is replaced by `[cloud]`.

## 0.3.0 (alpha), renamed from MarkaShield

The project was renamed from **MarkaShield** to **StolasEDR**, a product of
HadesHound. Nothing about detection or response changed with the rename.

- Binaries: `markashieldd`, `markashield` → `stolasedrd`, `stolasedr`.
- systemd unit: `markashieldd.service` → `stolasedr.service`.
- Paths: `/etc/markashield` → `/etc/stolasedr`, `/var/lib/markashield` →
  `/var/lib/stolasedr`, socket `/run/stolasedr/stolasedr.sock`, database
  `stolasedr.db`.
- nftables table `inet markashield` → `inet stolasedr`.
- Environment variables `MARKASHIELD_*` → `STOLASEDR_*`.
- YARA rule prefix `MS_` → `STOLAS_`; ransomware decoys
  `.0000-stolasedr-decoy.docx`.
- `stolasedr exceptions` is an alias of `stolasedr allow`.
- `[account]` configuration section (`plan`, `server_id`, `watcher_id`) for
  the upcoming admin panel, reported by the `status` API method.
- ASCII logo in the CLI.

Upgrading an existing MarkaShield install: unpack the release archive and run
`sudo bash migrate-from-markashield.sh`. It moves configuration, allowlist,
quarantine and history to the new paths and installs the new version.

### Features of 0.3.0

- Protect mode: nftables bans with escalation, miner termination, quarantine
  of critical files, with refusals that never lock out an administrator.
- Security audit with a 0-100 score.
- Agent API for the CLI, the Telegram bot and the future admin panel.
- SQLite event history (90 days).
