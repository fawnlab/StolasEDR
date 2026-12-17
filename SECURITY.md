# Security policy

StolasEDR runs as root on the servers it protects, so a vulnerability in it
can be a vulnerability in every one of those servers. Reports are welcome and
handled first.

## Reporting a vulnerability

Please report privately, not in a public issue:

- GitHub: **Security → Report a vulnerability** on this repository (private
  advisory, visible only to the maintainers);
- or e-mail [hello@stolasedr.com](mailto:hello@stolasedr.com) with
  "security" in the subject.

Include what you can: the affected version (`stolas --version`), how to
reproduce, and what an attacker gains. A proof of concept helps but is not
required.

We aim to:

| Step | Within |
|---|---|
| Acknowledge the report | 3 days |
| First assessment and severity | 7 days |
| Fix released for critical and high issues | 30 days |

We will credit you in the release notes unless you prefer otherwise, and ask
you to keep the details private until a fixed release is out and agents had
a chance to update (usually 14 days after the release).

## Supported versions

Only the latest release receives security fixes. Agents update themselves
from signed releases (`[updates] mode`), or with `sudo stolas update`.

## Scope

In scope:

- the agent (`stolasedrd`) and the CLI (`stolasedr`, `stolas`): privilege
  escalation through the control socket, the API, the Telegram bot,
  crafted files, logs, process names or network input the agent parses;
  bypassing confirmation of actions; anything that makes the agent ban,
  kill or quarantine what it must not (its own administrator, system
  processes);
- the installer (`get.sh`, `install.sh`) and the self-update: anything that
  installs code not signed with the release key;
- verification of the signed rule feed.

Out of scope: an attacker who already has root on the server stopping or
removing the agent (expected; the cloud reports a server that goes silent),
detection gaps (send them as ordinary issues or rule requests), and
denial of service that needs root.

## How releases are protected

Release archives are listed in `SHA256SUMS`, which is signed offline with a
key that never touches CI or a server; the installer and the agent accept
nothing else. Build provenance is attested by GitHub Actions. Dependencies
are checked against the RustSec advisory database and a license policy on
every change (`cargo deny`). Details: [`docs/RELEASING.md`](docs/RELEASING.md).
