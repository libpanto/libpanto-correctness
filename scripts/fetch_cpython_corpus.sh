#!/usr/bin/env bash
set -euo pipefail

DEST="$(cd "$(dirname "$0")/.." && pwd)/corpora/cpython-email"

if [ -d "$DEST" ]; then
    echo "Already exists: $DEST"
    exit 0
fi

mkdir -p "$(dirname "$DEST")"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git clone --depth 1 --filter=blob:none --sparse https://github.com/python/cpython.git "$TMP/cpython"
git -C "$TMP/cpython" sparse-checkout set Lib/test/test_email/data
mv "$TMP/cpython/Lib/test/test_email/data" "$DEST"

echo "Fetched CPython email fixtures into $DEST ($(find "$DEST" -type f | wc -l | tr -d ' ') files)"
