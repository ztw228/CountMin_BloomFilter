#!/bin/bash
# Apply reduce_simd API extension (patches + overlay) onto an eNetSTL checkout.
# Safe to run together with other members' extensions (e.g. popcnt) in any order:
# hunks only touch lines that no other extension touches.
#
# Usage:
#   ./apply.sh [enetstl_dir=../eNetSTL]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENETSTL_DIR="${1:-$SCRIPT_DIR/../eNetSTL}"

if [ ! -d "$ENETSTL_DIR/src/LKMs/eNetSTL" ]; then
    echo "[ERROR] Invalid eNetSTL directory: $ENETSTL_DIR" >&2
    exit 1
fi

echo "[1/2] Copying overlay files into $ENETSTL_DIR ..."
cp -rv "$SCRIPT_DIR/overlay/." "$ENETSTL_DIR/"

echo "[2/2] Applying patches onto $ENETSTL_DIR ..."
for p in "$SCRIPT_DIR/patches/"*.patch; do
    [ -f "$p" ] || continue
    if git -C "$ENETSTL_DIR" apply --reverse --check "$p" 2>/dev/null; then
        echo "  -> Already applied: $(basename "$p")"
    elif git -C "$ENETSTL_DIR" apply --check "$p" 2>/dev/null; then
        # Plain apply works even when module.c already carries another
        # member's (uncommitted) patch; --3way would refuse in that case.
        git -C "$ENETSTL_DIR" apply "$p"
        echo "  -> Applied: $(basename "$p")"
    else
        git -C "$ENETSTL_DIR" apply --3way "$p"
        echo "  -> Applied (3-way): $(basename "$p")"
    fi
done

echo ""
echo "Done! Next step: rebuild eNetSTL.ko (and test_reduce_simd / exp_lru) inside enetstl-dev:v1 container."
