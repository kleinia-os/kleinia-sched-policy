#!/usr/bin/env bash
# Build iox_*/cax_* policy binaries from Sunny0Yang/iosched_ext@CPIPC against
# Kleinia kernel-bits. Produces static ELF loaders (zero runtime deps).
#
# Usage: build-io.sh <kernel-bits-dir> <src-dir> <out-dir> [kernel-tree]
#   kernel-bits-dir: Kleinia kernel-bits from the kernel workspace's
#                    kartifact.sh (vmlinux.h [+ libbpf/])
#   src-dir:         iosched_ext CPIPC checkout (patched in a copy, never in place)
#   kernel-tree:     kleinia kernel tree (UAPI headers for libbpf + patched libbpf.a
#                    if kernel-bits doesn't carry it yet)
set -euo pipefail

BITS="${1:?kernel-bits dir}"
SRC_IN="${2:?iosched_ext src dir}"
OUT="${3:?out dir}"
KTREE="${4:-}"

HERE="$(cd "$(dirname "$0")" && pwd)"

VMLINUX_H="$BITS/vmlinux.h"
grep -q 'struct iosched_ext_ops' "$VMLINUX_H" || { echo "kernel-bits vmlinux.h lacks iosched_ext_ops (wrong kernel?)"; exit 1; }
grep -q 'struct cache_ext_ops'  "$VMLINUX_H" || { echo "kernel-bits vmlinux.h lacks cache_ext_ops (wrong kernel?)"; exit 1; }

# patched libbpf (bpf_map__attach_cache_ext_ops): kernel-bits first, kernel tree fallback
LIBBPF_A="$BITS/libbpf/libbpf.a"
[ -f "$LIBBPF_A" ] || LIBBPF_A="${KTREE:?need kernel tree or kernel-bits/libbpf/libbpf.a}/tools/lib/bpf/libbpf.a"
[ -f "$LIBBPF_A" ] || { echo "patched libbpf.a missing at $LIBBPF_A — run: make -C <tree>/tools/lib/bpf -j\$(nproc)"; exit 1; }

# work on a patched copy; upstream/ and checkouts stay pristine
SRC="$OUT/src"
rm -rf "$SRC"
cp -a "$SRC_IN" "$SRC"
patch -d "$SRC" -p1 --quiet < "$HERE/patches/iosched-ext-cpipc-kleinia-7.2.11-compat.patch"

cmake -S "$SRC" -B "$OUT/build" \
  -DVMLINUX_H_INPUT="$(realpath "$VMLINUX_H")" \
  -DLIBBPF_A="$(realpath "$LIBBPF_A")" \
  ${KTREE:+-DKERNEL_SRC="$(realpath "$KTREE")"} \
  -DPOLICIES_STATIC_LINK=ON \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$OUT/build" -j"$(nproc)"

# never let the host-BTF fallback slip in silently
cmp -s "$OUT/build/generated/vmlinux.h" "$VMLINUX_H" || { echo "generated vmlinux.h diverges from kernel-bits (fallback happened?)"; exit 1; }

install -d "$OUT/usr/bin"
fail=0
while IFS= read -r -d '' bin; do
  file "$bin" | grep -q 'statically linked' || { echo "NON-STATIC: $bin"; fail=1; }
done < <(find "$OUT/build/io" "$OUT/build/cache" -maxdepth 1 -type f -executable ! -name '*.skel' -print0)
[ "$fail" = 0 ] || exit 1
find "$OUT/build/io" "$OUT/build/cache" -maxdepth 1 -type f -executable ! -name '*.skel' \
  -exec install -m0755 {} "$OUT/usr/bin/" \;
echo "installed ($(ls "$OUT/usr/bin" | wc -l)): $(ls "$OUT/usr/bin" | tr '\n' ' ')"
