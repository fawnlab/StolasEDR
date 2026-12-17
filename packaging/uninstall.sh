#!/usr/bin/env bash
# Removes StolasEDR. Configuration, allowlist and quarantine are kept unless
# --purge is given.
# Usage: sudo stolasedr-uninstall [--purge]   (or: sudo bash uninstall.sh)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo bash uninstall.sh" >&2
    exit 1
fi

# Read before --purge deletes the configuration.
enrolled=0
if grep -qE '^[[:space:]]*server_id[[:space:]]*=' /etc/stolasedr/config.toml 2>/dev/null; then
    enrolled=1
fi

systemctl disable --now stolasedr >/dev/null 2>&1 || true
# A rollback timer left by a recent self-update would put the binaries back.
systemctl stop 'stolasedr-rollback-*.timer' >/dev/null 2>&1 || true
# The agent's own nftables table (bans and the network pool).
if command -v nft >/dev/null 2>&1; then
    nft delete table inet stolasedr >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/stolasedr.service
systemctl daemon-reload
rm -f /usr/local/bin/stolasedrd /usr/local/bin/stolasedr
[ -L /usr/local/bin/stolas ] && rm -f /usr/local/bin/stolas
rm -f /usr/local/sbin/stolasedr-uninstall

# Ransomware decoy files placed by the agent.
for dir in /root /srv /var/www /var/backups /home; do
    [ -d "$dir" ] && find "$dir" -xdev -maxdepth 2 -name '.0000-stolasedr-decoy.docx' -delete 2>/dev/null || true
done

if [ "${1:-}" = "--purge" ]; then
    if [ -d /var/lib/stolasedr/quarantine ] && [ -n "$(ls -A /var/lib/stolasedr/quarantine 2>/dev/null | grep -v '^index.json$' || true)" ]; then
        echo "Note: deleting quarantined files in /var/lib/stolasedr/quarantine"
    fi
    rm -rf /etc/stolasedr /var/lib/stolasedr
    echo "StolasEDR removed, including configuration and quarantine."
else
    echo "StolasEDR removed. Configuration (/etc/stolasedr) and data"
    echo "(/var/lib/stolasedr, including quarantine) were kept."
    echo "Run with --purge to delete them too."
fi

if [ "$enrolled" -eq 1 ]; then
    echo
    echo "This server was connected to the StolasEDR cloud. Disconnect it in the"
    echo "panel too (Servers -> this server -> Disconnect from the cloud), or it"
    echo "will be reported as silent and keep its place in your plan."
fi
