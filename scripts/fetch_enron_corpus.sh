#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/corpora/enron"
URL="${ENRON_URL:-https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz}"
ARCHIVE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --archive)
            ARCHIVE="${2:-}"
            shift 2
            ;;
        *)
            echo "usage: $0 [--archive /path/to/enron_mail_20150507.tar.gz]" >&2
            exit 2
            ;;
    esac
done

if [ -d "$DEST" ]; then
    echo "Already exists: $DEST"
    exit 0
fi

mkdir -p "$DEST"

if [ -n "$ARCHIVE" ]; then
    echo "==> Extracting local archive: $ARCHIVE"
    tar -xzf "$ARCHIVE" -C "$DEST" --strip-components=1
else
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    TARBALL="$TMP/enron_mail_20150507.tar.gz"
    echo "==> Downloading Enron corpus (~423 MB) from $URL"
    curl -fL --retry 3 --continue-at - "$URL" -o "$TARBALL"
    echo "==> Extracting into $DEST (~517k emails, ~1.7 GB)"
    tar -xzf "$TARBALL" -C "$DEST" --strip-components=1
fi

echo "Fetched Enron corpus into $DEST"
