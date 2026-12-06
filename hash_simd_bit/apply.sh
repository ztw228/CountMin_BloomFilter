#!/bin/bash
# Apply the hash_simd_bit API extension (patches + overlay) onto an eNetSTL
# checkout (upstream commit 1399664). Safe to run together with the other
# members' extensions (popcnt, reduce_simd) in any order: the module.c hunks
# only touch lines no other extension touches. Re-running is a no-op.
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
        git -C "$ENETSTL_DIR" apply "$p"
        echo "  -> Applied: $(basename "$p")"
    else
        git -C "$ENETSTL_DIR" apply --3way "$p"
        echo "  -> Applied (3-way): $(basename "$p")"
    fi
done

echo ""
echo "Done! Next: rebuild eNetSTL.ko, then build test_hash_simd_bit exp_bloom exp5 exp5fix"
echo "      (see README.md section 3 or vmware/40_build.sh)."
