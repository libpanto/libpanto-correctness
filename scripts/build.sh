#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIBPANTO_DIR="${LIBPANTO_DIR:-$ROOT/../libpanto}"
BUILD_ZIG=1

for arg in "$@"; do
    case "$arg" in
        --no-zig) BUILD_ZIG=0 ;;
        *)
            echo "usage: $0 [--no-zig]" >&2
            exit 2
            ;;
    esac
done

if [ ! -d "$LIBPANTO_DIR" ]; then
    echo "error: LIBPANTO_DIR not found: $LIBPANTO_DIR" >&2
    exit 1
fi

if [ "$BUILD_ZIG" -eq 1 ]; then
    echo "==> Building libpanto ($LIBPANTO_DIR)"
    (cd "$LIBPANTO_DIR" && zig build)
fi

echo "==> Building bin/diffcheck"
mkdir -p "$ROOT/bin"
(
    cd "$ROOT"
    CGO_CFLAGS="-DPANTO_STATIC -I$LIBPANTO_DIR/include -I$LIBPANTO_DIR/zig-out/include" \
    CGO_LDFLAGS="$LIBPANTO_DIR/zig-out/lib/libpanto.a" \
    go build -a -o "$ROOT/bin/diffcheck" ./cmd/diffcheck
)

echo "Built $ROOT/bin/diffcheck"
