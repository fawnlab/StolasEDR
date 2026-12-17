#!/usr/bin/env bash
# Checks that the release public key in packaging/get.sh (PEM, used by the
# installer) and RELEASE_PUBLIC_KEY_HEX in crates/stolasedr-core/src/release.rs
# (used by self-update) are the same P-256 key, and that neither is a
# placeholder. Run from the repository root; the release workflow runs it.
set -euo pipefail

root="${1:-.}"
get_sh="$root/packaging/get.sh"
release_rs="$root/crates/stolasedr-core/src/release.rs"

die() { printf 'check-release-key: %s\n' "$*" >&2; exit 1; }

grep -q 'RELEASE_KEY_NOT_SET' "$get_sh" && die "$get_sh still has the RELEASE_KEY_NOT_SET placeholder"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# The PEM block assigned to RELEASE_PUBLIC_KEY.
awk '
    /^RELEASE_PUBLIC_KEY=/ { on = 1; sub(/^RELEASE_PUBLIC_KEY=\047/, "") }
    on { line = $0; sub(/\047$/, "", line); print line }
    on && /-----END PUBLIC KEY-----/ { exit }
' "$get_sh" > "$tmp/release.pub"
grep -q 'BEGIN PUBLIC KEY' "$tmp/release.pub" || die "no PEM public key in $get_sh"

openssl pkey -pubin -in "$tmp/release.pub" -noout -text > "$tmp/text" 2>/dev/null \
    || die "the key in $get_sh is not a valid public key"
grep -Eq 'prime256v1|P-256' "$tmp/text" || die "the key in $get_sh is not P-256 (prime256v1)"

# Uncompressed point = last 65 bytes of the DER SubjectPublicKeyInfo.
pem_hex="$(openssl pkey -pubin -in "$tmp/release.pub" -outform DER | tail -c 65 | od -An -v -tx1 | tr -d ' \n')"
rs_hex="$(grep -A1 'pub const RELEASE_PUBLIC_KEY_HEX' "$release_rs" | grep -o '"[0-9a-fA-F]*"' | tr -d '"' | tr 'A-F' 'a-f')"

[ -n "$rs_hex" ] || die "RELEASE_PUBLIC_KEY_HEX not found in $release_rs"
case "$rs_hex" in *[!0]*) ;; *) die "RELEASE_PUBLIC_KEY_HEX in $release_rs is all zeros" ;; esac
[ "$pem_hex" = "$rs_hex" ] || die "get.sh and release.rs hold different keys:
  get.sh     $pem_hex
  release.rs $rs_hex"

echo "release key OK: get.sh and release.rs match ($pem_hex)"
