#!/usr/bin/env bash
# Builds static (musl) release binaries for the current architecture and packs
# them with the install scripts into dist/stolasedr-<version>-<arch>.tar.gz.
#
# Static binaries run on every supported Ubuntu release (20.04 included),
# regardless of the glibc version of the build machine.
#
# Prerequisites on Ubuntu:  sudo apt install build-essential musl-tools
# Usage:                    bash packaging/build-dist.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
ARCH="$(uname -m)"
TARGET="${ARCH}-unknown-linux-musl"

if ! command -v musl-gcc >/dev/null 2>&1; then
    echo "musl-gcc not found: sudo apt install musl-tools" >&2
    exit 1
fi
if ! rustup target list --installed | grep -qx "$TARGET"; then
    rustup target add "$TARGET"
fi

cargo test --workspace
cargo build --release --target "$TARGET"

OUT="dist/stolasedr-${VERSION}-${ARCH}"
rm -rf "$OUT"
mkdir -p "$OUT"
cp "target/$TARGET/release/stolasedrd" "target/$TARGET/release/stolasedr" "$OUT/"
cp packaging/stolasedr.service packaging/config.example.toml \
   packaging/install.sh packaging/uninstall.sh \
   packaging/migrate-from-markashield.sh LICENSE.md "$OUT/"
cp docs/TESTERS.md "$OUT/README.md"
chmod +x "$OUT/install.sh" "$OUT/uninstall.sh" "$OUT/migrate-from-markashield.sh"

tar -C dist -czf "$OUT.tar.gz" "$(basename "$OUT")"
(cd dist && sha256sum "$(basename "$OUT").tar.gz" > "$(basename "$OUT").tar.gz.sha256")

echo
echo "Built $OUT.tar.gz"
cat "$OUT.tar.gz.sha256"
