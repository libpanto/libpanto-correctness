#!/usr/bin/env bash
set -euo pipefail

DEST="$(cd "$(dirname "$0")/.." && pwd)/corpora/spamassassin"
BASE_URL="https://spamassassin.apache.org/old/publiccorpus"
ARCHIVES=(
    "20030228_easy_ham.tar.bz2"
    "20030228_hard_ham.tar.bz2"
    "20030228_spam.tar.bz2"
)

mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

for archive in "${ARCHIVES[@]}"; do
    echo "==> Fetching $archive"
    curl -fsSL "$BASE_URL/$archive" -o "$TMP/$archive"
    tar -xjf "$TMP/$archive" -C "$DEST"
done

# Remove SpamAssassin directory index files (not emails)
find "$DEST" -type f -name 'cmds' -delete

echo "Fetched SpamAssassin corpus into $DEST ($(find "$DEST" -type f | wc -l | tr -d ' ') messages)"
