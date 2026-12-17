#!/usr/bin/env bash
# StolasEDR one-command installer.
#
#   curl -fsSL https://github.com/hadeshound/StolasEDR/releases/latest/download/get.sh | sudo bash
#   curl -fsSL .../get.sh | sudo bash -s -- --token <token from the panel>
#
# Options:
#   --token TOKEN     connect the server to the StolasEDR cloud after install
#                     (or set STOLASEDR_TOKEN instead, to keep it out of `ps`)
#   --url URL         cloud API address for --token (default: built-in)
#   --version X.Y.Z   install this version instead of the latest
#   --lang en|ru      language of alerts and of the CLI (default: en)
#   --panel SET       what the panel may do on this server: read (default),
#                     standard (plus bans, quarantine, killing processes,
#                     locking accounts) or full (everything); see
#                     `stolas panel allow --help`
#
# The release is verified before anything is installed: SHA256SUMS must carry
# a valid signature of the StolasEDR release key below (ECDSA P-256, checked
# with openssl), and the archive must match its checksum in that list.
set -euo pipefail

RELEASES="${STOLASEDR_RELEASES:-https://github.com/hadeshound/StolasEDR/releases}"

# Release signing public key (docs/RELEASING.md).
RELEASE_PUBLIC_KEY='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDBvR93WTjFhiZUFsBrE0kQIsYkYG
qgI2KK159HFsS9Y7DyASi0dicauIyMoABo2eeXO4KsBSe3Of/F75xmDHIg==
-----END PUBLIC KEY-----'

say() { printf '%s\n' "$*"; }
die() { printf 'StolasEDR installer: %s\n' "$*" >&2; exit 1; }

fetch() { # url output
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$2" "$1"
    else
        die "curl or wget is required"
    fi
}

main() {
    local token="${STOLASEDR_TOKEN:-}" url="" version="" lang="" panel=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --token) token="${2:-}"; shift 2 ;;
            --url) url="${2:-}"; shift 2 ;;
            --version) version="${2#v}"; shift 2 ;;
            --lang) lang="${2:-}"; shift 2 ;;
            --panel) panel="${2:-}"; shift 2 ;;
            -h|--help) sed -n '2,21p' "$0" 2>/dev/null || true; exit 0 ;;
            *) die "unknown option: $1" ;;
        esac
    done

    # Checked before anything is downloaded, so a typo installs nothing.
    case "$lang" in
        ""|en|ru) ;;
        *) die "unsupported --lang '$lang' (en, ru)" ;;
    esac
    case "$panel" in
        ""|read|standard|full) ;;
        *) die "unknown --panel '$panel' (read, standard, full)" ;;
    esac

    [ "$(id -u)" -eq 0 ] || die "run as root: curl -fsSL ... | sudo bash"
    [ "$(uname -s)" = "Linux" ] || die "Linux only"
    command -v systemctl >/dev/null 2>&1 || die "systemd is required"
    for tool in openssl sha256sum tar; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required (install it with your package manager)"
    done
    # A placeholder or damaged key is not a key: refuse rather than skip checks.
    printf '%s
' "$RELEASE_PUBLIC_KEY" | openssl pkey -pubin -noout >/dev/null 2>&1         || die "this installer has no valid release key; install from a release archive"

    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64|aarch64) ;;
        arm64) arch=aarch64 ;;
        *) die "unsupported architecture: $arch (x86_64 and aarch64 are supported)" ;;
    esac

    local base
    if [ -n "$version" ]; then
        base="$RELEASES/download/v$version"
    else
        base="$RELEASES/latest/download"
    fi

    local tmp
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" EXIT
    cd "$tmp"

    say "Downloading the signed checksum list..."
    fetch "$base/SHA256SUMS" SHA256SUMS
    fetch "$base/SHA256SUMS.sig" SHA256SUMS.sig
    printf '%s\n' "$RELEASE_PUBLIC_KEY" > release.pub
    if ! openssl dgst -sha256 -verify release.pub -signature SHA256SUMS.sig SHA256SUMS >/dev/null 2>&1; then
        die "SIGNATURE CHECK FAILED: the release is not signed by StolasEDR. Nothing was installed."
    fi
    say "Signature OK."

    local file
    file="$(awk -v a="-$arch.tar.gz" '{ f = $2; sub(/^\*/, "", f) } f ~ /^stolasedr-[0-9]+\.[0-9]+\.[0-9]+-/ && substr(f, length(f) - length(a) + 1) == a { print f; exit }' SHA256SUMS)"
    [ -n "$file" ] || die "the release has no archive for $arch"
    if [ -n "$version" ] && [ "$file" != "stolasedr-$version-$arch.tar.gz" ]; then
        die "the signed list does not contain version $version"
    fi

    say "Downloading $file..."
    fetch "$base/$file" "$file"
    grep -E "^[0-9a-f]{64} [ *]$file\$" SHA256SUMS > check.sha256
    sha256sum -c --status check.sha256 || die "CHECKSUM MISMATCH for $file. Nothing was installed."
    say "Checksum OK."

    tar -xzf "$file" --no-same-owner
    local dir="${file%.tar.gz}"
    [ -f "$dir/install.sh" ] || die "the archive has no install.sh"
    bash "$dir/install.sh"

    # Language first, so that the alerts sent after enrolment are already in it.
    if [ -n "$lang" ]; then
        /usr/local/bin/stolasedr lang "$lang"
    fi
    if [ -n "$panel" ]; then
        /usr/local/bin/stolasedr panel allow "$panel"
    fi
    if [ -n "$token" ]; then
        say
        say "Connecting to the StolasEDR cloud..."
        if [ -n "$url" ]; then
            /usr/local/bin/stolasedr enroll "$token" --url "$url"
        else
            /usr/local/bin/stolasedr enroll "$token"
        fi
    fi
}

# Everything runs from main, so a download cut short never runs half a script.
main "$@"
