#!/usr/bin/env bash
# Build the iox_*/cax_* policy loaders from the in-tree sources (loaders/)
# against Kleinia kernel-bits. Produces static ELF loaders (zero runtime
# deps).
#
# Usage: build-io.sh <kernel-bits-dir> <out-dir> [kernel-tree]
#   kernel-bits-dir: Kleinia kernel-bits from the kernel workspace's
#                    kartifact.sh (vmlinux.h [+ libbpf/])
#   kernel-tree:     kleinia kernel tree (UAPI headers for libbpf + patched
#                    libbpf.a if kernel-bits doesn't carry it yet)
set -euo pipefail
BITS="${1:?kernel-bits dir}"
OUT="${2:?out dir}"
KTREE="${3:-}"

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lock.sh"

# the loaders are bound to this kernel's private iosched_ext/cache_ext ABI:
# the kernel-bits must be stamped (by kartifact.sh) with the locked kernel
# version
KVER_LOCK="$(lock_get kernel-bits kver)"
[ -f "$BITS/kver" ] || { echo "FATAL: $BITS/kver stamp missing (regenerate kernel-bits via kartifact.sh)"; exit 1; }
KVER_BITS="$(cat "$BITS/kver")"
[ "$KVER_BITS" = "$KVER_LOCK" ] || { echo "FATAL: kernel-bits are $KVER_BITS, lock pins $KVER_LOCK"; exit 1; }

VMLINUX_H="$BITS/vmlinux.h"
grep -q 'struct iosched_ext_ops' "$VMLINUX_H" || { echo "kernel-bits vmlinux.h lacks iosched_ext_ops (wrong kernel?)"; exit 1; }
grep -q 'struct cache_ext_ops'  "$VMLINUX_H" || { echo "kernel-bits vmlinux.h lacks cache_ext_ops (wrong kernel?)"; exit 1; }

# patched libbpf (bpf_map__attach_cache_ext_ops): kernel-bits first, kernel tree fallback
LIBBPF_A="$BITS/libbpf/libbpf.a"
[ -f "$LIBBPF_A" ] || LIBBPF_A="${KTREE:?need kernel tree or kernel-bits/libbpf/libbpf.a}/tools/lib/bpf/libbpf.a"
[ -f "$LIBBPF_A" ] || { echo "patched libbpf.a missing at $LIBBPF_A — run: make -C <tree>/tools/lib/bpf -j\$(nproc)"; exit 1; }

# patched libbpf headers: kernel-bits carry libbpf/include/bpf (the tree's
# tools/lib/bpf headers) plus tools/include/uapi; the loaders must compile
# against them, not the system libbpf headers (no bpf_map__attach_cache_ext_ops
# there). Without kernel-bits headers a kernel tree must be given.
LIBBPF_INC_ARGS=()
if [ -d "$BITS/libbpf/include/bpf" ]; then
  LIBBPF_INC_ARGS=(-DLIBBPF_INCLUDE_DIR="$BITS/libbpf/include;$BITS/tools/include/uapi")
elif [ -z "$KTREE" ]; then
  echo "FATAL: kernel-bits lack libbpf/include/bpf and no kernel tree given — loaders would compile against unpatched system libbpf headers"
  exit 1
fi

# build from a copy of the in-tree sources so the tracked tree stays pristine
# even if a cmake custom command writes into the source dir
SRC="$OUT/src"
rm -rf "$SRC"
mkdir -p "$OUT"
cp -a "$HERE/../loaders" "$SRC"

# clean configure: a stale CMake cache would pin the previous libbpf
# include dirs and silently survive pin changes
rm -rf "$OUT/build"
cmake -S "$SRC" -B "$OUT/build" \
  -DVMLINUX_H_INPUT="$(realpath "$VMLINUX_H")" \
  -DLIBBPF_A="$(realpath "$LIBBPF_A")" \
  "${LIBBPF_INC_ARGS[@]}" \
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
