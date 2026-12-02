#!/bin/bash
# Apply hash_simd_bit API extension (patches + overlay) onto an eNetSTL checkout.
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
    else
        git -C "$ENETSTL_DIR" apply --3way "$p"
        echo "  -> Applied: $(basename "$p")"
    fi
done

echo ""
echo "Done! Next step: rebuild eNetSTL.ko (and test_hash_simd_bit.o) inside enetstl-dev:v1 container."
