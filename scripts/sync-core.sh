#!/usr/bin/env bash
# One-way sync of the zero-dependency rule & audit engine from tedinroc/clawfence/lib/*
# into civicairlock/core/. Never modifies upstream clawfence.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CORE_DIR="$ROOT_DIR/core"
LOCAL_SRC="${1:-}"
FILES=(intent.js intent-store.js action.js decide.js audit.js queue.js util.js)

mkdir -p "$CORE_DIR"

if [[ -n "$LOCAL_SRC" ]]; then
  if [[ ! -d "$LOCAL_SRC/lib" ]]; then
    echo "ERROR: $LOCAL_SRC/lib not found" >&2
    exit 1
  fi
  SHA="$(git -C "$LOCAL_SRC" rev-parse HEAD 2>/dev/null || echo "local-working-tree")"
  SRC_DESC="local:$LOCAL_SRC"
  for f in "${FILES[@]}"; do
    cp "$LOCAL_SRC/lib/$f" "$CORE_DIR/$f"
  done
else
  SHA="$(gh api repos/tedinroc/clawfence/commits/main --jq .sha)"
  SRC_DESC="github:tedinroc/clawfence@main"
  for f in "${FILES[@]}"; do
    gh api "repos/tedinroc/clawfence/contents/lib/$f?ref=$SHA" --jq .content \
      | python3 -c 'import sys,base64; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))' \
      > "$CORE_DIR/$f"
  done
fi

cat > "$CORE_DIR/UPSTREAM_COMMIT" <<EOF
source=$SRC_DESC
commit=$SHA
synced_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
files=${FILES[*]}
EOF

echo "Synced ${#FILES[@]} core files from $SRC_DESC ($SHA) -> $CORE_DIR"
if [[ -d "$ROOT_DIR/test" ]] && ls "$ROOT_DIR/test"/*.test.mjs >/dev/null 2>&1; then
  echo "Running civicairlock test suite..."
  node --test "$ROOT_DIR/test"/*.test.mjs
fi
