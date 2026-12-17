#!/usr/bin/env bash
# Moves every link of the agent repository to a new GitHub address:
#   bash packaging/set-repository.sh NewOwner/stolasedr
# Reads the current address from Cargo.toml (`repository`) and replaces it in
# the agent sources, docs and scripts (not in cloud/ and internal/, which are
# separate). The panel (RELEASES_URL in wrangler.jsonc) and the site
# (src/config/site.ts) keep their own copies: change them too.
set -euo pipefail

new="${1:-}"
[[ "$new" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || {
    echo "usage: $0 Owner/repo" >&2
    exit 1
}
cd "$(dirname "$0")/.."

old="$(sed -n 's#^repository = "https://github.com/\([^"]*\)".*#\1#p' Cargo.toml | head -1)"
[ -n "$old" ] || { echo "no repository = \"https://github.com/...\" in Cargo.toml" >&2; exit 1; }
if [ "$old" = "$new" ]; then
    echo "already $new"
    exit 0
fi

mapfile -t files < <(grep -rlF "$old" . \
    --exclude-dir=.git --exclude-dir=target --exclude-dir=node_modules \
    --exclude-dir=cloud --exclude-dir=internal --exclude='TZ_*.md' || true)
for f in "${files[@]}"; do
    old_re="${old//./\.}"
    sed -i "s#$old_re#$new#g" "$f"
    echo "updated $f"
done
echo "$old -> $new in ${#files[@]} files. Check: grep -rn \"$old\" ."
