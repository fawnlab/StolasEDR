#!/usr/bin/env bash
# StolasEDR end-to-end test: simulates attacks on THIS server and checks that
# the agent raised the expected alerts and, in protect mode, responded.
#
# Run it only on a disposable test server with the agent installed and
# running. It creates and removes a user, a cron job, files in /var/www and
# /tmp, starts a fake "miner" (a copy of sleep), makes failed SSH logins to
# itself and touches a ransomware decoy. Nothing harmful runs, but alerts are
# real (Telegram, cloud).
#
#   sudo bash tests/e2e/run.sh --i-understand
#   sudo bash tests/e2e/run.sh --i-understand --protect   # also checks responses
#
# --protect switches the agent to protect mode for the run and back at the
# end. Exit code 0 when every check passed.
set -uo pipefail

SOCKET="${STOLASEDR_SOCKET:-/run/stolasedr/stolasedr.sock}"
CONFIG="${STOLASEDR_CONFIG:-/etc/stolasedr/config.toml}"
TAG="stolasedr-e2e"
WEBROOT="/var/www/$TAG"
USER_NAME="$TAG"

confirmed=0
protect=0
for arg in "$@"; do
    case "$arg" in
        --i-understand) confirmed=1 ;;
        --protect) protect=1 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done
if [ "$confirmed" -ne 1 ]; then
    sed -n '2,16p' "$0"
    echo "Refusing to run without --i-understand." >&2
    exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }
[ -S "$SOCKET" ] || { echo "agent is not running ($SOCKET missing)" >&2; exit 2; }

passed=0
failed=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; passed=$((passed + 1)); }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; failed=$((failed + 1)); }

# Sends one request to the agent's control socket and prints the JSON answer.
agent() {
    python3 - "$SOCKET" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
print(data.decode())
PY
}

# Highest event id so far.
last_event_id() {
    agent '{"cmd":"api","request":{"method":"events","params":{"limit":1}}}' |
        python3 -c 'import json,sys; d=json.load(sys.stdin)["response"]["data"]; print(d[0]["id"] if d else 0)'
}

# wait_for_event <kind> <seconds> [text]: an event of this kind newer than
# $BASELINE whose title or fields contain text.
wait_for_event() {
    local kind="$1" timeout="$2" text="${3:-}" waited=0
    while [ "$waited" -lt "$timeout" ]; do
        if agent '{"cmd":"api","request":{"method":"events","params":{"limit":200}}}' |
            python3 -c '
import json, sys
kind, text, base = sys.argv[1], sys.argv[2], int(sys.argv[3])
events = json.load(sys.stdin)["response"]["data"]
ok = any(e["id"] > base and e["kind"] == kind and text in json.dumps(e, ensure_ascii=False) for e in events)
sys.exit(0 if ok else 1)' "$kind" "$text" "$BASELINE"; then
            return 0
        fi
        sleep 3
        waited=$((waited + 3))
    done
    return 1
}

original_mode=""
miner_pid=""
cleanup() {
    [ -n "$miner_pid" ] && kill -9 "$miner_pid" 2>/dev/null
    rm -rf "$WEBROOT" "/tmp/xmrig" "/etc/cron.d/$TAG"
    id "$USER_NAME" >/dev/null 2>&1 && userdel -r "$USER_NAME" >/dev/null 2>&1
    if [ -n "$original_mode" ]; then
        sed -i "/^\[general\]/,/^\[/ s/^mode = \"protect\"/mode = \"$original_mode\"/" "$CONFIG"
        systemctl reload stolasedr 2>/dev/null || true
    fi
    # Bans of 127.0.0.1 are refused by the agent; nothing to undo there.
}
trap cleanup EXIT

echo "StolasEDR end-to-end test on $(hostname)"
if agent '{"cmd":"ping"}' | grep -q '"pong"'; then pass "agent answers on the control socket"; else fail "agent answers on the control socket"; fi

if [ "$protect" -eq 1 ]; then
    original_mode="$(sed -n '/^\[general\]/,/^\[/ s/^mode = "\(.*\)"/\1/p' "$CONFIG" | head -1)"
    if [ "$original_mode" != "protect" ]; then
        sed -i '/^\[general\]/,/^\[/ s/^mode = ".*"/mode = "protect"/' "$CONFIG"
        systemctl reload stolasedr
        sleep 3
    else
        original_mode=""
    fi
fi

BASELINE="$(last_event_id)"
echo "Events after id $BASELINE count."

echo "1. Web shell dropped into a web root"
mkdir -p "$WEBROOT"
# shellcheck disable=SC2016
printf '<?php @eval($_POST["%s"]); ?>\n' "$TAG" > "$WEBROOT/shell.php"
if wait_for_event web_shell 60 "shell.php"; then pass "web_shell alert"; else fail "web_shell alert"; fi
if [ "$protect" -eq 1 ]; then
    sleep 2
    if [ ! -e "$WEBROOT/shell.php" ]; then pass "web shell quarantined"; else fail "web shell quarantined"; fi
fi

echo "2. Miner-like process started from /tmp"
cp "$(command -v sleep)" /tmp/xmrig
/tmp/xmrig 600 &
miner_pid=$!
if wait_for_event crypto_miner 90 "xmrig"; then pass "crypto_miner alert"; else fail "crypto_miner alert"; fi
if [ "$protect" -eq 1 ]; then
    sleep 3
    if kill -0 "$miner_pid" 2>/dev/null; then fail "miner process stopped"; else pass "miner process stopped"; fi
fi

echo "3. Cron persistence"
echo "*/5 * * * * root /bin/true # $TAG" > "/etc/cron.d/$TAG"
if wait_for_event persistence 120 "$TAG"; then pass "persistence alert (cron)"; else fail "persistence alert (cron)"; fi

echo "4. New user with an SSH key"
useradd -m -s /bin/bash "$USER_NAME"
if wait_for_event new_user 120 "$USER_NAME"; then pass "new_user alert"; else fail "new_user alert"; fi
home="$(getent passwd "$USER_NAME" | cut -d: -f6)"
install -d -m 700 -o "$USER_NAME" "$home/.ssh"
ssh-keygen -q -t ed25519 -N "" -C "$TAG" -f "$home/.ssh/e2e" >/dev/null
install -m 600 -o "$USER_NAME" "$home/.ssh/e2e.pub" "$home/.ssh/authorized_keys"
if wait_for_event persistence 120 "authorized_keys"; then pass "persistence alert (authorized_keys)"; else fail "persistence alert (authorized_keys)"; fi

echo "5. SSH brute force (failed logins to 127.0.0.1)"
if command -v ssh >/dev/null; then
    for i in $(seq 1 15); do
        ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 "nosuchuser$i-$TAG@127.0.0.1" true >/dev/null 2>&1
    done
    if wait_for_event ssh_brute_force 60; then pass "ssh_brute_force alert"; else fail "ssh_brute_force alert"; fi
else
    fail "ssh client not installed"
fi

echo "6. Ransomware decoy modified"
decoy="$(find /var/www /home /srv /root -maxdepth 4 -name '.0000-stolasedr-decoy*' -type f 2>/dev/null | head -1)"
if [ -n "$decoy" ]; then
    printf 'encrypted' >> "$decoy"
    if wait_for_event ransomware 60 || wait_for_event canary_removed 5; then
        pass "ransomware alert ($decoy)"
    else
        fail "ransomware alert ($decoy)"
    fi
else
    fail "no ransomware decoy found (is [ransomware] enabled?)"
fi

echo
echo "Passed: $passed, failed: $failed"
[ "$failed" -eq 0 ]
