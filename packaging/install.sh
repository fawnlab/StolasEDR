#!/usr/bin/env bash
# Installs or upgrades StolasEDR from a release archive.
# Usage: sudo bash install.sh   (run from the unpacked archive directory)
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root: sudo bash install.sh" >&2
    exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemd is required" >&2
    exit 1
fi
for file in stolasedrd stolasedr stolasedr.service; do
    if [ ! -f "$DIR/$file" ]; then
        echo "Missing $file next to install.sh" >&2
        exit 1
    fi
done

echo "Installing binaries to /usr/local/bin"
install -m 0755 "$DIR/stolasedrd" /usr/local/bin/stolasedrd
install -m 0755 "$DIR/stolasedr" /usr/local/bin/stolasedr
# Short name for the CLI.
ln -sfn stolasedr /usr/local/bin/stolas
if [ -f "$DIR/uninstall.sh" ]; then
    install -m 0755 "$DIR/uninstall.sh" /usr/local/sbin/stolasedr-uninstall
fi

echo "Installing systemd unit"
install -m 0644 "$DIR/stolasedr.service" /etc/systemd/system/stolasedr.service

install -d -m 0700 /etc/stolasedr /etc/stolasedr/rules /var/lib/stolasedr
if [ ! -f /etc/stolasedr/config.toml ] && [ -f "$DIR/config.example.toml" ]; then
    echo "Creating /etc/stolasedr/config.toml"
    install -m 0600 "$DIR/config.example.toml" /etc/stolasedr/config.toml
fi

systemctl daemon-reload
systemctl enable stolasedr >/dev/null 2>&1
systemctl restart stolasedr

sleep 1
if systemctl is-active --quiet stolasedr; then
    echo
    echo "StolasEDR is running."
    echo
    echo "Next step, connect Telegram alerts:"
    echo "    sudo stolasedr telegram set"
    echo
    echo "Then open the menu:"
    echo "    sudo stolasedr"
else
    echo "The agent failed to start. Logs: journalctl -u stolasedr -n 50" >&2
    exit 1
fi
