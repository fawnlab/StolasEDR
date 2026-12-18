#!/usr/bin/env bash
# Migrates an existing MarkaShield installation (the former name of
# StolasEDR) to StolasEDR, keeping configuration, allowlist, quarantine and
# event history, then installs the new version from this archive.
# Usage: sudo bash migrate-from-markashield.sh   (from the unpacked archive)
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo bash migrate-from-markashield.sh" >&2
    exit 1
fi
if [ ! -f "$DIR/install.sh" ]; then
    echo "Run this script from the unpacked StolasEDR archive (install.sh not found)" >&2
    exit 1
fi

OLD_CONF=/etc/markashield
OLD_STATE=/var/lib/markashield
NEW_CONF=/etc/stolasedr
NEW_STATE=/var/lib/stolasedr

if [ ! -d "$OLD_CONF" ] && [ ! -d "$OLD_STATE" ] && [ ! -f /etc/systemd/system/markashieldd.service ]; then
    echo "No MarkaShield installation found; running a regular install."
    exec bash "$DIR/install.sh"
fi

echo "Stopping MarkaShield"
systemctl disable --now markashieldd >/dev/null 2>&1 || true

# The old agent drops its nftables table on clean shutdown; remove leftovers.
# Active bans are not carried over: the new agent restores bans recorded in
# its database when it starts.
if command -v nft >/dev/null 2>&1; then
    nft delete table inet markashield 2>/dev/null || true
fi

move_dir() {
    local old=$1 new=$2
    [ -d "$old" ] || return 0
    if [ -e "$new" ] && [ -n "$(ls -A "$new" 2>/dev/null)" ]; then
        echo "$new already exists and is not empty; leaving $old in place" >&2
        return 0
    fi
    rmdir "$new" 2>/dev/null || true
    echo "Moving $old -> $new"
    mv "$old" "$new"
}

move_dir "$OLD_CONF" "$NEW_CONF"
move_dir "$OLD_STATE" "$NEW_STATE"

# Event history and ban records.
if [ -d "$NEW_STATE" ]; then
    for suffix in "" -wal -shm; do
        if [ -f "$NEW_STATE/markashield.db$suffix" ]; then
            mv "$NEW_STATE/markashield.db$suffix" "$NEW_STATE/stolasedr.db$suffix"
        fi
    done
    # The persistence baseline lists the old systemd unit and binaries; let
    # the new agent record a fresh baseline instead of reporting the rename
    # itself as a persistence change.
    rm -f "$NEW_STATE/persistence-baseline.json"
fi

# Paths inside the configuration (rules_dir and similar).
if [ -f "$NEW_CONF/config.toml" ]; then
    sed -i 's#/etc/markashield#/etc/stolasedr#g; s#/var/lib/markashield#/var/lib/stolasedr#g' \
        "$NEW_CONF/config.toml"
    chmod 0600 "$NEW_CONF/config.toml"
fi

echo "Removing the old unit and binaries"
rm -f /etc/systemd/system/markashieldd.service
rm -f /usr/local/bin/markashieldd /usr/local/bin/markashield
rm -rf /run/markashield
systemctl daemon-reload

# Old ransomware decoys; the new agent places its own.
for dir in /root /srv /var/www /var/backups /home; do
    if [ -d "$dir" ]; then
        find "$dir" -xdev -maxdepth 2 -name '.0000-markashield-decoy.docx' -delete 2>/dev/null || true
    fi
done

echo "Installing StolasEDR"
bash "$DIR/install.sh"

echo
echo "Migration complete. Configuration: $NEW_CONF, data: $NEW_STATE."
echo "Telegram settings were kept; if you created a new bot for StolasEDR,"
echo "connect it with: sudo stolasedr telegram set"
